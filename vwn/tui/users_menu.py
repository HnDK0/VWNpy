"""Подменю управления пользователями."""

from collections.abc import Callable

from vwn.core import config, shell
from vwn.core.color import console
from vwn.tui.helpers import ask_index, confirm, menu_loop, run_task, wait_key


def manage_users() -> None:
    from vwn.modules import users as usr
    from vwn.modules.sub import rebuild_all_sub_files
    usr.init_users_file()

    def render() -> None:
        users_list = usr.list_users()
        console.print(f"\n[bold]Пользователи[/]  ({len(users_list)})")
        if users_list:
            for i, u in enumerate(users_list, 1):
                uuid_short = u["uuid"][:8]
                tok_short = u["token"][:8] if u["token"] else "?"
                console.print(f"  {i:2d}. {usr.get_cached_flag()} {u['label']:20s}  {uuid_short}...  tok={tok_short}")
        console.print("")

    def pick_user():
        """Выбрать пользователя по номеру; печатает причину, если нельзя."""
        user_list = usr.list_users()
        if not user_list:
            console.print("  [yellow]Нет пользователей[/]")
            wait_key()
            return None, None
        n = ask_index("Номер пользователя", len(user_list))
        if n is None:
            return None, None
        return n, user_list[n - 1]

    def add_user() -> None:
        label = input("  Имя пользователя (пусто=авто): ").strip() or None
        r = run_task("Добавление", lambda: usr.add_user(label))
        if r:
            console.print(f"  [bright_green]{r['label']} — {r['uuid']}[/]")
        wait_key()

    def delete_user() -> None:
        user_list = usr.list_users()
        if len(user_list) <= 1:
            console.print("  [red]Нельзя удалить последнего пользователя[/]")
            wait_key()
            return
        n = ask_index("Номер пользователя", len(user_list))
        if n is None:
            return
        u = user_list[n - 1]
        if not confirm(f"Удалить '{u['label']}'?"):
            return
        run_task("Удаление", lambda: usr.remove_user(n))
        wait_key()

    def rename_user() -> None:
        n, u = pick_user()
        if n is None:
            return
        new_label = input(f"  Новое имя [{u['label']}]: ").strip()
        if new_label:
            run_task("Переименование", lambda: usr.rename_user(n, new_label))
            wait_key()

    def rekey_user() -> None:
        n, u = pick_user()
        if n is None:
            return
        if not confirm(f"Сменить UUID для '{u['label']}'? Старый UUID перестанет работать"):
            return
        new_uuid = usr.rekey_user(n)
        if new_uuid:
            console.print(f"  [bright_green]Новый UUID: {new_uuid}[/]")
        wait_key()

    def reissue_token() -> None:
        n, u = pick_user()
        if n is None:
            return
        if not confirm(f"Сменить токен подписки для '{u['label']}'? Старые ссылки перестанут работать"):
            return
        new_token = usr.reissue_token(n)
        if new_token:
            console.print(f"  [bright_green]Новый токен: {new_token}[/]")
        wait_key()

    def show_qr() -> None:
        _, u = pick_user()
        if u is None:
            return
        dom = config.vwn_conf_get("DOMAIN") or "?"
        server_ip = config.vwn_conf_get("SERVER_IP") or "?"
        from vwn.modules.sub import build_user_sub_file
        try:
            build_user_sub_file(u["uuid"], u["label"], u["token"], dom, server_ip)
        except Exception as exc:  # показать URL даже при сбое пересборки
            console.print(f"  [yellow]Не удалось пересобрать подписку: {exc}[/]")
        sub_url = usr.get_sub_url(u["label"], u["token"]) or (
            f"https://{dom}/sub/{usr.sub_filename(u['label'], u['token'])}")
        safe = usr.safe_label(u["label"])
        html_url = f"https://{dom}/sub/{safe}_{u['token']}.html"
        yaml_url = usr.get_sub_yaml_url(u["label"], u["token"]) or (
            f"https://{dom}/sub/{safe}_{u['token']}.yaml")
        console.print(f"\n  {usr.get_cached_flag()} [bold]{u['label']}[/]")
        console.print(f"  UUID: {u['uuid']}")
        console.print(f"  Sub URL: [bright_green]{sub_url}[/]")
        console.print(f"  Mihomo:  [bright_green]{yaml_url}[/]")
        console.print(f"  HTML:    [bright_green]{html_url}[/]")
        r = shell.run(["qrencode", "-t", "ANSIUTF8"], input=sub_url,
                      capture=True, check=False)
        if r.stdout:
            console.print(r.stdout, markup=False)
        wait_key()

    def rebuild_subs() -> None:
        run_task("Пересборка подписок",
                 lambda: rebuild_all_sub_files(strict=True))
        wait_key()

    def build() -> list[tuple[str, Callable[[], object]]]:
        return [
            ("Добавить пользователя", add_user),
            ("Удалить пользователя", delete_user),
            ("Переименовать", rename_user),
            ("Сменить UUID (rekey)", rekey_user),
            ("Сменить токен подписки", reissue_token),
            ("QR + URL подписки", show_qr),
            ("Пересобрать все подписки", rebuild_subs),
        ]

    menu_loop(build, render)
