"""Подменю безопасности."""

import ipaddress
import shutil
from collections.abc import Callable

from vwn.core import shell
from vwn.core.color import console
from vwn.core.system import _DNS_PRESETS, dns_set, dns_status, setup_system_dns
from vwn.modules.security import _parse_ssh_port
from vwn.tui.helpers import (ask_port, confirm, menu_loop, run_task,
                             show_ufw_status, wait_key)


def _apply_dns() -> None:
    """Применить DNS: системный resolv.conf, сброс кэша, рестарт активных сервисов."""
    setup_system_dns()
    if shutil.which("resolvectl"):
        shell.run(["resolvectl", "flush-caches"], check=False)
    from vwn.cores import refresh
    refresh.restart_active_services()


def _ask_ip(version: int, prompt: str) -> "str | None":
    """Ввод IP нужного семейства; пусто — None, неверный формат — переспрос."""
    label = "IPv4" if version == 4 else "IPv6"
    while True:
        raw = input(f"  {prompt}: ").strip()
        if not raw:
            return None
        try:
            addr = ipaddress.ip_address(raw)
        except ValueError:
            addr = None
        if addr is None or addr.version != version:
            console.print(f"  Некорректный {label}-адрес: {raw}", style="red", markup=False)
            continue
        return raw


def _dns_menu() -> None:
    """Подменю выбора DNS-провайдера."""
    presets = [
        ("Cloudflare (1.1.1.1 / 2606:4700:4700::1111)", "cloudflare"),
        ("Google (8.8.8.8 / 2001:4860:4860::8888)", "google"),
        ("Quad9 (9.9.9.9 / 2620:fe::fe)", "quad9"),
        ("AdGuard (94.140.14.14 / 2a10:50c0::ad1)", "adguard"),
        ("OpenDNS (208.67.222.222 / 2620:119:35::35)", "opendns"),
    ]

    def render() -> None:
        st = dns_status()
        current = st["preset"] or "auto"
        console.print("\n[bold]Настройка DNS[/]")
        console.print(f"  Текущий: {current}")
        if st["v4"][0]:
            console.print(f"  IPv4: {st['v4'][0]}, {st['v4'][1]}")
        if st["v6"][0]:
            console.print(f"  IPv6: {st['v6'][0]}, {st['v6'][1]}")
        console.print("")

    def apply_preset(key: str):
        def _do() -> None:
            p = _DNS_PRESETS[key]
            dns_set(key, p["v4"][0], p["v4"][1], p["v6"][0], p["v6"][1])
            _apply_dns()
            console.print(f"  [bright_green]DNS установлен: {p['name']} и применён.[/]")
            wait_key()
        return _do

    def reset_auto() -> None:
        dns_set("")
        _apply_dns()
        console.print("  [bright_green]DNS сброшен на автовыбор и применён.[/]")
        wait_key()

    def custom() -> None:
        console.print("  IPv4 primary (пусто — отмена):")
        v4p = _ask_ip(4, "IPv4 primary")
        if not v4p:
            return
        console.print(f"  IPv4 fallback (пусто = {v4p}):")
        v4f = _ask_ip(4, "IPv4 fallback") or v4p
        console.print("  IPv6 primary (пусто — нет):")
        v6p = _ask_ip(6, "IPv6 primary") or ""
        v6f = ""
        if v6p:
            console.print("  IPv6 fallback (пусто — нет):")
            v6f = _ask_ip(6, "IPv6 fallback") or ""
        dns_set("custom", v4p, v4f, v6p, v6f)
        _apply_dns()
        console.print("  [bright_green]DNS установлен и применён.[/]")
        wait_key()

    def build() -> list[tuple[str, Callable[[], object]]]:
        items: list[tuple[str, Callable[[], object]]] = [
            (label, apply_preset(key)) for label, key in presets
        ]
        items.append(("Кастомный ввод", custom))
        items.append(("Сбросить на автовыбор", reset_auto))
        return items

    menu_loop(build, render)


def security_menu() -> None:
    from vwn.modules.security import (bbr_status, bbr_enable, bbr_disable,
                                      fail2ban_install, fail2ban_remove,
                                      fail2ban_status, fail2ban_stop,
                                      ufw_status, ufw_allow, ufw_deny,
                                      change_ssh_port, ssh_disable_password_auth,
                                      ssh_password_auth_status,
                                      webjail_status, webjail_enable,
                                      webjail_disable,
                                      ipv6_status, ipv6_disable, ipv6_enable,
                                      cpu_guard_status, cpu_guard_enable,
                                      cpu_guard_disable)

    def render() -> None:
        states = shell.services_active(["fail2ban.service"])
        f2b_active = states.get("fail2ban.service", False)
        bbr = bbr_status()
        f2b = fail2ban_status(active=f2b_active)
        ufw = ufw_status()
        wj = webjail_status(active=f2b_active)
        ipv6 = ipv6_status()
        cg = cpu_guard_status()
        sh = ssh_password_auth_status()
        dns = dns_status()
        console.print("\n[bold]Безопасность[/]")
        console.print(f"  BBR:      {'[bright_green]включён[/]' if bbr['enabled'] else '[yellow]выключен[/]'} ({bbr['algo']})")
        console.print(f"  Fail2Ban: {'[bright_green]активен[/]' if f2b['active'] else '[red]остановлен[/]'} ({f2b['jailed']} забанено)")
        console.print(f"  WebJail:  {'[bright_green]включён[/]' if wj['enabled'] else '[yellow]выключен[/]'} ({wj['banned']} забанено)")
        console.print(f"  UFW:      {'[bright_green]активен[/]' if ufw.get('active') else '[red]неактивен[/]'}")
        console.print(f"  IPv6:     {'[red]выкл[/]' if ipv6['disabled'] else '[bright_green]вкл[/]'}")
        console.print(f"  CPU Guard: {'[bright_green]вкл[/]' if cg else '[red]выкл[/]'}")
        console.print(f"  SSH порт: {_parse_ssh_port()}  Пароль: {'[red]ДА[/]' if sh['password_auth'] else '[green]НЕТ[/]'}  Root вход: {'[red]ДА (пароль)[/]' if sh['root_password_login'] else '[green]prohibit-password[/]'}")
        dns_preset = dns["preset"]
        dns_v4 = dns["v4"][0] if dns["v4"][0] else "авто"
        dns_v6 = dns["v6"][0] if dns["v6"][0] else "нет"
        preset_name = _DNS_PRESETS.get(dns_preset, {}).get("name", dns_preset) if dns_preset else "авто"
        console.print(f"  DNS:      {preset_name}  IPv4: {dns_v4}  IPv6: {dns_v6}")

    def run_action(title: str, fn) -> None:
        run_task(title, fn)
        wait_key()

    def ssh_hardening() -> None:
        if not confirm("Отключить парольный вход SSH? Нужен рабочий SSH-ключ"):
            return
        run_action("SSH hardening (key-only)", ssh_disable_password_auth)

    def remove_f2b() -> None:
        if confirm("Удалить Fail2Ban?"):
            run_action("Удаление Fail2Ban", fail2ban_remove)

    def ufw_ports() -> None:
        show_ufw_status(ufw_status())
        wait_key()

    def ufw_allow_port() -> None:
        p = ask_port()
        if p:
            run_action(f"Разрешить порт UFW {p}", lambda: ufw_allow(p, "tcp"))

    def ufw_deny_port() -> None:
        p = ask_port()
        if p:
            run_action(f"Заблокировать порт UFW {p}", lambda: ufw_deny(p, "tcp"))

    def toggle_cpu_guard() -> None:
        if cpu_guard_status():
            run_action("Выключение CPU Guard", cpu_guard_disable)
        else:
            run_action("Включение CPU Guard", cpu_guard_enable)

    def change_ssh() -> None:
        p = ask_port("Новый SSH порт")
        if p:
            run_action(f"Смена SSH порта на {p}", lambda: change_ssh_port(p))

    def build() -> list[tuple[str, Callable[[], object]]]:
        return [
            ("Включить BBR", lambda: run_action("Включение BBR", bbr_enable)),
            ("Выключить BBR (→ cubic)", lambda: run_action("Выключение BBR", bbr_disable)),
            ("Установить и запустить Fail2Ban",
             lambda: run_action("Установка Fail2Ban", fail2ban_install)),
            ("Остановить Fail2Ban", lambda: run_action("Остановка Fail2Ban", fail2ban_stop)),
            ("Удалить Fail2Ban", remove_f2b),
            ("Открытые порты UFW", ufw_ports),
            ("Разрешить порт UFW", ufw_allow_port),
            ("Заблокировать порт UFW", ufw_deny_port),
            ("Включить WebJail (nginx-probe)",
             lambda: run_action("Включение WebJail", webjail_enable)),
            ("Выключить WebJail", lambda: run_action("Выключение WebJail", webjail_disable)),
            ("Выключить IPv6", lambda: run_action("Выключение IPv6", ipv6_disable)),
            ("Включить IPv6", lambda: run_action("Включение IPv6", ipv6_enable)),
            ("Сменить SSH порт", change_ssh),
            ("Вкл/Выкл CPU Guard", toggle_cpu_guard),
            ("SSH: отключить парольный вход (key-only)", ssh_hardening),
            ("Настроить DNS", _dns_menu),
        ]

    menu_loop(build, render)
