"""Подменю CDN."""

import getpass
import os
from collections.abc import Callable

from vwn.core import config
from vwn.core.color import console
from vwn.tui.helpers import (ask_index, ask_list, confirm, edit_list_in_editor,
                             menu_loop, run_task, wait_key)


def _conf_int(key: str, default: int) -> int:
    """Прочитать число из vwn.conf; при мусоре вернуть default (меню не падает)."""
    try:
        v = int(str(config.vwn_conf_get(key) or "").strip())
        return v if v > 0 else default
    except ValueError:
        return default


def _cdn_menu_scanner_settings() -> None:
    items = [
        ("CDN_AUTOSCAN_COUNT", "Выборка (кол-во IP)", 200, 1, 100000),
        ("CDN_SCAN_PARALLEL", "Воркеры", 40, 1, 100000),
        ("CDN_SCAN_TIMEOUT", "Таймаут (сек)", 3, 1, 100000),
        ("CDN_TOP_COUNT", "Показывать IP XHTTP/WS", 1, 1, 10),
    ]
    vals = {key: str(_conf_int(key, default)) for key, _, default, _, _ in items}

    def render() -> None:
        console.print("\n[bold]Настройки сканера[/]")

    def change(key: str, label: str, lo: int, hi: int):
        def _do() -> None:
            new_v = input(f"  {label} [{vals[key]}]: ").strip()
            if not new_v:
                return
            if not (new_v.isdigit() and lo <= int(new_v) <= hi):
                console.print(f"  [red]Нужно целое число от {lo} до {hi}[/]")
                return
            config.vwn_conf_set(key, str(int(new_v)))
            vals[key] = str(int(new_v))
            console.print("  [bright_green]Сохранено[/]")
        return _do

    def build() -> list[tuple[str, Callable[[], object]]]:
        return [(f"{label}: {vals[key]}", change(key, label, lo, hi))
                for key, label, _, lo, hi in items]

    menu_loop(build, render)


def _gcore_ensure_token(force_prompt: bool = False) -> bool:
    """Токен Gcore в vwn.conf; при отсутствии — скрытый ввод getpass."""
    from vwn.modules import gcore_cdn
    tok = "" if force_prompt else (config.vwn_conf_get("GCORE_API_KEY") or "")
    if tok:
        return True
    tok = getpass.getpass("  Gcore API-токен (скрыто): ").strip()
    if not tok:
        console.print("  [red]Токен не задан[/]")
        return False
    try:
        gcore_cdn.set_token(tok)
    except ValueError as exc:
        console.print(f"  [red]{exc}[/]")
        return False
    return True


def _gcore_callbacks():
    def conf_cb(payload: dict) -> bool:
        t = payload.get("type")
        if t == "dns_delete_a_aaaa":
            console.print("  Конфликтующие apex-записи:")
            for rr in payload.get("records") or []:
                console.print(
                    f"    {rr.get('name')} {rr.get('type')} "
                    f"{rr.get('resource_records')}", markup=False)
            return confirm(
                "Удалить конфликтующие apex-записи "
                f"(A/AAAA/CNAME) для {payload.get('domain')}?")
        if t in ("dns_sync_a", "dns_rollback_cname"):
            console.print("  Конфликтующие apex-записи:")
            for rr in payload.get("records") or []:
                console.print(
                    f"    {rr.get('name')} {rr.get('type')} "
                    f"{rr.get('resource_records')}", markup=False)
            if t == "dns_sync_a":
                return confirm(
                    f"Заменить apex {payload.get('domain')} на A "
                    f"{payload.get('ip')} (удалить чужие записи)?")
            return confirm(
                f"Вернуть apex {payload.get('domain')} на CNAME "
                f"{payload.get('target')} (удалить чужие записи)?")
        if t == "dns_manual_delete":
            return confirm(f"Удалить CNAME {payload.get('domain')} вручную?")
        if t == "origin_sources":
            console.print(
                f"  Origin sources: {payload.get('current')} -> "
                f"{payload.get('desired')}", markup=False)
            return confirm("Изменить source origin group?")
        if t == "resource_top":
            console.print(f"  Resource diff: {payload.get('diff')}",
                          markup=False)
            return confirm("Изменить настройки существующего ресурса?")
        if t == "options":
            console.print("  Options diff:", markup=False)
            for d in payload.get("diff") or []:
                console.print(
                    f"    {d.get('option')}: {d.get('current')} -> "
                    f"{d.get('desired')}", markup=False)
            return confirm("Применить новые options?")
        return confirm("Продолжить изменение Gcore?")

    def progress(msg: str) -> None:
        console.print(f"  {msg}", markup=False)

    return conf_cb, progress


def _gcore_change_token() -> None:
    if _gcore_ensure_token(force_prompt=True):
        console.print("  [bright_green]Токен Gcore обновлён[/]")
    wait_key()


def _gcore_master() -> None:
    from vwn.modules import gcore_cdn
    from vwn.core.validate import validate_domain
    default = config.vwn_conf_get("GCORE_DOMAIN") or ""
    dom = input(f"  GCORE_DOMAIN [{default}]: ").strip() or default
    if not dom:
        console.print("  [red]GCORE_DOMAIN обязателен[/]")
        wait_key()
        return
    try:
        dom = validate_domain(dom)
    except ValueError as exc:
        console.print(f"  [red]Некорректный домен: {exc}[/]")
        wait_key()
        return
    if not _gcore_ensure_token():
        wait_key()
        return
    mode = ask_list("DNS для Gcore", ["Gcore DNS API (авто)", "manual"])
    if mode is None:
        return
    dns_mode = "gcore" if mode.startswith("Gcore") else "manual"
    custom_cert = None
    if confirm("Задать fallback custom-сертификат (пути cert/key)?"):
        cp = input("  Путь к cert.pem: ").strip()
        kp = input("  Путь к key.pem: ").strip()
        if cp or kp:
            if not (cp and kp):
                console.print(
                    "  [red]Нужно указать оба пути: cert.pem и key.pem[/]")
                wait_key()
                return
            if not (os.path.isfile(cp) and os.path.isfile(kp)):
                console.print(
                    "  [red]Файлы cert/key не найдены[/]")
                wait_key()
                return
            custom_cert = (cp, kp)
    conf_cb, progress = _gcore_callbacks()
    res = run_task(
        "Gcore CDN мастер",
        lambda: gcore_cdn.setup(
            dom, dns_mode=dns_mode, custom_cert=custom_cert,
            confirm=conf_cb, progress=progress))
    if isinstance(res, dict) and res.get("paused"):
        console.print(
            f"  Пауза ({res.get('stage')}): {res.get('message', '')}",
            markup=False)
        stage = res.get("stage") if isinstance(res, dict) else ""
        prompt = ("Продолжить после выполнения DNS-шага?"
                  if stage in ("dns_manual", "dns_verify")
                  else "Продолжить настройку Gcore?")
        if confirm(prompt):
            res = run_task(
                "Gcore CDN продолжить",
                lambda: gcore_cdn.resume(
                    dom, dns_mode=dns_mode, custom_cert=custom_cert,
                    confirm=conf_cb, progress=progress))
            if isinstance(res, dict) and res.get("paused"):
                console.print(
                    f"  Пауза ({res.get('stage')}): {res.get('message', '')}",
                    markup=False)
    wait_key()


def _gcore_status_resume() -> None:
    from vwn.modules import gcore_cdn
    st = gcore_cdn.status()
    ssl = st.get("ssl") or {}
    dns = st.get("dns") or {}
    console.print("\n[bold]Gcore CDN[/]")
    console.print(f"  Провайдер: {st.get('provider')}  Домен: {st.get('domain') or '-'}")
    console.print(f"  Этап: {st.get('stage') or '-'}  Активен: {'да' if st.get('active') else 'нет'}")
    console.print(f"  Origin group: {st.get('origin_group_id') or '-'}  Resource: {st.get('resource_id') or '-'}")
    console.print(f"  SSL: {ssl.get('mode') or '-'} / {ssl.get('status') or '-'} (id: {ssl.get('le_id') or ssl.get('custom_id') or '-'})")
    rec_type = st.get("record_type") or dns.get("record_type") or "cname"
    if rec_type == "a":
        dns_rec = f"A {st.get('managed_ip') or dns.get('managed_ip') or '-'}"
    else:
        dns_rec = f"CNAME {st.get('dns_target') or dns.get('target') or '-'}"
    console.print(
        f"  DNS: {dns.get('mode') or '-'} / {dns.get('status') or '-'}  "
        f"запись: {dns_rec}  zone: {dns.get('zone') or '-'}")
    if rec_type == "a":
        console.print(
            "  Внимание: pinned A на один edge (без geo-маршрутизации Gcore); "
            "SPoF, failover ограничен TTL.")
    console.print(f"  Edge IP: {st.get('edge_ip') or '-'}")
    stage = st.get("stage") or ""
    hints = {
        "dns_manual": "Создайте CNAME вручную и выберите «Продолжить».",
        "dns_verify": "DNS ещё не подтверждён (dig); выберите «Продолжить».",
        "ssl_pending": "LE-сертификат ещё выпускается; выберите «Продолжить».",
        "activate": "Осталось выбрать/применить edge IP и активировать gcore.",
        "returned": "Выполнен возврат на Cloudflare; Gcore-ресурс остался.",
    }
    if stage in hints:
        console.print(f"  Подсказка: {hints[stage]}")
    if not st.get("domain"):
        wait_key()
        return
    if (not st.get("active") and stage != "returned"
            and confirm("Продолжить настройку Gcore (resume)?")):
        if not _gcore_ensure_token():
            wait_key()
            return
        dns_mode = dns.get("mode") if dns.get("mode") in ("gcore", "manual") else "gcore"
        conf_cb, progress = _gcore_callbacks()
        res = run_task(
            "Gcore CDN продолжить",
            lambda: gcore_cdn.resume(
                st["domain"], dns_mode=dns_mode,
                confirm=conf_cb, progress=progress))
        if isinstance(res, dict) and res.get("paused"):
            console.print(
                f"  Пауза ({res.get('stage')}): {res.get('message', '')}",
                markup=False)
    wait_key()


def _gcore_retry_cert() -> None:
    from vwn.modules import gcore_cdn
    st = gcore_cdn.status()
    dom = st.get("domain") or config.vwn_conf_get("GCORE_DOMAIN") or input(
        "  GCORE_DOMAIN: ").strip()
    if not dom:
        console.print("  [red]Домен не задан[/]")
        wait_key()
        return
    if not _gcore_ensure_token():
        wait_key()
        return
    dns_mode = (st.get("dns") or {}).get("mode")
    if dns_mode not in ("gcore", "manual"):
        dns_mode = "gcore"
    conf_cb, progress = _gcore_callbacks()
    res = run_task(
        "Gcore повторить сертификат",
        lambda: gcore_cdn.retry_certificate(
            dom, dns_mode=dns_mode, confirm=conf_cb, progress=progress))
    if isinstance(res, dict) and res.get("paused"):
        console.print(f"  Пауза: {res.get('message', '')}", markup=False)
    wait_key()


def _gcore_return_cf() -> None:
    from vwn.modules import gcore_cdn
    if not confirm("Вернуться на Cloudflare? DNS основного домена не трогается; "
                   "Gcore-ресурс остаётся (удаление — отдельный teardown)"):
        return
    res = run_task("Возврат на Cloudflare",
                   gcore_cdn.return_to_cloudflare)
    if isinstance(res, dict) and not res.get("connect_host"):
        console.print(
            "  [yellow]Рабочий CF connect_host не найден — "
            "CDN-ссылки Cloudflare не опубликованы[/]")
    wait_key()


def _gcore_rollback_cname() -> None:
    from vwn.modules import gcore_cdn
    st = gcore_cdn.status()
    dom = st.get("domain") or config.vwn_conf_get("GCORE_DOMAIN") or ""
    if not dom:
        console.print("  [red]Домен не задан[/]")
        wait_key()
        return
    if not confirm(
            f"Вернуть DNS {dom} на CNAME target (rollback A→CNAME)? "
            "Авто-перепинка A будет выключена (auto_pin=false)"):
        return
    if not _gcore_ensure_token():
        wait_key()
        return
    conf_cb, progress = _gcore_callbacks()
    run_task(
        "Gcore DNS rollback",
        lambda: gcore_cdn.rollback_to_cname(
            dom, confirm=conf_cb, progress=progress))
    wait_key()


def _gcore_teardown() -> None:
    from vwn.modules import gcore_cdn
    st = gcore_cdn.status()
    dom = st.get("domain") or config.vwn_conf_get("GCORE_DOMAIN") or ""
    if not dom:
        console.print("  [red]Домен не задан[/]")
        wait_key()
        return
    if not confirm(f"Удалить Gcore-ресурс и восстановить DNS для {dom}?"):
        return
    if not _gcore_ensure_token():
        wait_key()
        return
    conf_cb, progress = _gcore_callbacks()
    run_task(
        "Gcore teardown",
        lambda: gcore_cdn.teardown(dom, confirm=conf_cb, progress=progress))
    wait_key()


def manage_cdn() -> None:
    from vwn.modules.cdn import (status, set_mode, scan,
                                  find_best, find_best_valid, apply_ip, ping,
                                  blacklist_add, blacklist_list, blacklist_clear,
                                  domains_list, domains_add, domains_remove,
                                  init_sources, install_watcher, remove_watcher)
    from vwn.modules import cdn as _cdn_mod
    init_sources()

    def render() -> None:
        s = status()
        mode_str = s["mode"]
        ip_str = s["ip"] or "нет"
        ping_str = f" ({s['ping_ms']}ms)" if s["ping_ms"] else ""
        w_str = "[bright_green]вкл[/]" if s["watcher"] else "[red]выкл[/]"
        cnt = _conf_int("CDN_AUTOSCAN_COUNT", 200)
        wk = _conf_int("CDN_SCAN_PARALLEL", 40)
        to = _conf_int("CDN_SCAN_TIMEOUT", 3)
        top = _conf_int("CDN_TOP_COUNT", 1)
        prov = s.get("provider", "cloudflare")
        gdom = config.vwn_conf_get("GCORE_DOMAIN") or "-"
        console.print("\n[bold]CDN[/]")
        console.print(f"  Провайдер: {prov}" +
                      (f"  |  GCORE_DOMAIN: {gdom}" if prov == "gcore" else ""))
        console.print(f"  Режим: {mode_str}  |  Активный IP: {ip_str}{ping_str}")
        console.print(f"  Вотчер: {w_str}  |  Кэш: {s['found_count']} IP  |  Скан: {cnt}×{wk}w/{to}s  |  top={top}")

    def off() -> None:
        if not confirm("Выключить CDN (основной домен)?"):
            return
        run_task("CDN выкл", lambda: set_mode("off"))
        wait_key()

    def manual() -> None:
        ip = input("  IP или домен: ").strip()
        if ip:
            def _apply() -> bool:
                set_mode("manual")
                return apply_ip(ip)
            run_task("Применить ручной", _apply)
            wait_key()

    def auto_resolve() -> None:
        run_task("Авто-резолв", lambda: set_mode("auto_resolve"))
        wait_key()

    def auto_scan() -> None:
        run_task("Авто-сканер", lambda: set_mode("auto_scan"))
        wait_key()

    def scan_now() -> None:
        run_task("Сканирование", lambda: scan(foreground=True) == 0)
        wait_key()

    def best_from_cache() -> None:
        ip = find_best_valid((config.vwn_conf_get("CDN_MODE") or ""))
        if ip:
            run_task("Применить лучший", lambda: apply_ip(ip))
        else:
            console.print("  [yellow]Нет кандидатов[/]")
        wait_key()

    def add_domain() -> None:
        d = input("  Домен: ").strip()
        if d:
            run_task("Добавление домена", lambda: domains_add(d))
            wait_key()

    def remove_domain() -> None:
        doms = domains_list()
        if not doms:
            console.print("  [yellow]Нет доменов[/]")
            wait_key()
            return
        for i, d in enumerate(doms, 1):
            console.print(f"  {i}. {d}")
        n = ask_index("Номер домена", len(doms))
        if n is None:
            return
        run_task("Удаление домена", lambda: domains_remove(n - 1))
        wait_key()

    def edit_domains() -> None:
        from vwn.modules.cdn import DOMAINS_FILE
        edit_list_in_editor(DOMAINS_FILE)
        wait_key()

    def blacklist_current() -> None:
        ip = status()["ip"]
        if not ip:
            console.print("  [yellow]Нет активного IP[/]")
            wait_key()
            return
        run_task("Чёрный список", lambda: blacklist_add(ip))
        best = find_best_valid((config.vwn_conf_get("CDN_MODE") or ""), ip)
        if best:
            run_task("Применение нового IP", lambda: apply_ip(best))
        else:
            console.print("  [yellow]Нет доступных IP для замены[/]")
        wait_key()

    def blacklist_show() -> None:
        bl = blacklist_list()
        if not bl:
            console.print("  [yellow]Пусто[/]")
            wait_key()
            return
        for ip in bl:
            console.print(f"  {ip}")
        if confirm("Очистить чёрный список?"):
            blacklist_clear()
            console.print("  [bright_green]Очищен[/]")
        wait_key()

    def toggle_watcher() -> None:
        if status()["watcher"]:
            run_task("Удаление вотчера", remove_watcher)
        else:
            run_task("Установка вотчера", install_watcher)
        wait_key()

    def check_ip() -> None:
        ip = input("  IP для проверки: ").strip()
        if not ip:
            return
        ms = ping(ip)
        if ms < 9999:
            console.print(f"  [bright_green]ДОСТУПЕН[/] ({ms}ms)")
        else:
            console.print("  [red]Недоступен[/]")
        wait_key()

    def edit_ips() -> None:
        from vwn.modules.cdn import IPS_FILE
        edit_list_in_editor(IPS_FILE)
        wait_key()

    def edit_found() -> None:
        edit_list_in_editor(_cdn_mod._provider_found_file())
        wait_key()

    def build() -> list[tuple[str, Callable[[], object]]]:
        return [
            ("Выключить (основной домен)", off),
            ("Ручной (фикс. IP/домен)", manual),
            ("Авто — резолв доменов", auto_resolve),
            ("Авто — сканер (кэш)", auto_scan),
            ("Сканировать новые IP", scan_now),
            ("Выбрать лучший из кэша", best_from_cache),
            ("Добавить домен в список", add_domain),
            ("Удалить домен из списка", remove_domain),
            ("Редактировать список доменов", edit_domains),
            ("Заблокировать текущий IP", blacklist_current),
            ("Показать/очистить чёрный список", blacklist_show),
            ("Установить/удалить вотчер", toggle_watcher),
            ("Проверить IP", check_ip),
            ("Настройки сканера", _cdn_menu_scanner_settings),
            ("Редактировать список IP (cdn_ips.txt)", edit_ips),
            (f"Редактировать кэш сканера ({os.path.basename(_cdn_mod._provider_found_file())})", edit_found),
            ("Gcore: мастер настройки", _gcore_master),
            ("Gcore: статус / продолжить", _gcore_status_resume),
            ("Gcore: повторить сертификат", _gcore_retry_cert),
            ("Вернуться на Cloudflare", _gcore_return_cf),
            ("Удалить Gcore-ресурс (teardown)", _gcore_teardown),
            ("Gcore: сменить API-токен", _gcore_change_token),
            ("Gcore: вернуть DNS на CNAME (rollback)", _gcore_rollback_cname),
        ]

    menu_loop(build, render)
