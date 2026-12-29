"""Системные утилиты: ОС, пакеты, swap, DNS, сеть."""

import ipaddress
import json
import os
import platform
import re
import secrets
import zipfile
import shutil
import socket
import subprocess
import sys
import tempfile
import concurrent.futures
import urllib.request

from vwn.core import config, shell
from vwn.core.atomic import write_atomic


def identify_os() -> str:
    """Вернуть пакетный менеджер: apt / dnf / yum."""
    for mgr in ("apt", "dnf", "yum"):
        if shutil.which(mgr):
            return mgr
    shell.die("Поддерживаются только системы с apt / dnf / yum")


# Единая конфигурация пакетного менеджера (ИСПРАВЛЕНИЕ багов 2.2/2.3:
# раньше удаление/переустановка хардкодили apt и ломались на RHEL).
_PM = {
    "apt": {
        "install": ["apt-get", "-y", "--no-install-recommends",
                    "-o", "Dpkg::Lock::Timeout=120", "install"],
        "remove": ["apt-get", "purge", "-y"],
        "update": ["apt-get", "update", "-o", "Acquire::http::Timeout=60"],
    },
    "dnf": {
        "install": ["dnf", "-y", "install", "--setopt=install_weak_deps=False"],
        "remove": ["dnf", "remove", "-y"],
        "update": ["dnf", "update"],
    },
    "yum": {
        "install": ["yum", "-y", "install", "--setopt=install_weak_deps=False"],
        "remove": ["yum", "remove", "-y"],
        "update": ["yum", "update"],
    },
}


def _pm() -> tuple:
    name = identify_os()
    return name, _PM[name]


def install_packages(pkgs) -> bool:
    """Установить список пакетов: проверка всех + один apt-get install."""
    pkgs = list(pkgs)
    if not pkgs:
        return True
    name, pm = _pm()
    # Headless-серверы: не лезть в интерактивные debconf-диалоги (kernel upgrade и т.п.)
    env = None
    if name == "apt":
        env = os.environ.copy()
        env["DEBIAN_FRONTEND"] = "noninteractive"
    missing = []
    for pkg in pkgs:
        if name == "apt" and _apt_installed(pkg):
            print(f"  {pkg}... SKIP")
        else:
            missing.append(pkg)
    if not missing:
        return True
    print(f"  {', '.join(missing)}... ", end="", flush=True)
    try:
        shell.run(pm["install"] + missing, env=env, check=True)
        print("OK")
        return True
    except Exception:
        print("RETRY")
        shell.run(pm["update"], check=False, env=env)
        shell.run(pm["install"] + missing, env=env, check=True)
        print("OK (retry)")
        return True


def install_package(pkg: str) -> bool:
    return install_packages([pkg])


def _apt_installed(pkg: str) -> bool:
    r = shell.run(["dpkg", "-s", pkg], check=False, capture=True)
    return r.returncode == 0 and "Status: install ok installed" in (r.stdout or "")


def nginx_has_grpc_module() -> bool:
    """XHTTP-gRPC требует http_grpc_module.

    В nginx 1.30+ grpc включён по умолчанию и не имеет --with- формы, поэтому
    в `nginx -V` его нет; модуль считаем отсутствующим, только если явно
    передан --without-http_grpc_module.
    """
    r = shell.run(["nginx", "-V"], check=False, capture=True)
    out = (r.stderr or "") + (r.stdout or "")  # nginx -V пишет в stderr
    return "--without-http_grpc_module" not in out


# nginx 1.30+ собираем из исходников nginx.org (как в старом коде), чтобы
# гарантированно иметь http_grpc_module, http_v2 и свежий релиз.
# 1.31.9 закрывает NGINX2Root (CVE-2026-123007 и др., уязвимы 1.9.5–1.31.8).
NGINX_TARGET_VER = "1.31.9"
NGINX_DOWNLOAD_PAGE = "https://nginx.org/en/download.html"


def nginx_src_url(version: str) -> str:
    return f"https://nginx.org/download/nginx-{version}.tar.gz"


def latest_nginx_version() -> str:
    """Последняя версия nginx по странице загрузок nginx.org (mainline/stable)."""
    with urllib.request.urlopen(NGINX_DOWNLOAD_PAGE, timeout=30) as resp:
        html = resp.read().decode("utf-8", "replace")
    versions = re.findall(r"nginx-(\d+\.\d+\.\d+)\.tar\.gz", html)
    if not versions:
        shell.die("не удалось определить последнюю версию nginx на nginx.org")
    return max(versions, key=lambda v: tuple(int(x) for x in v.split(".")))


def parse_nginx_version(text: str) -> "tuple[int, int, int] | None":
    """Вытянуть (major,minor,patch) из вывода `nginx -v` (пишет в stderr)."""
    m = re.search(r"nginx/(\d+)\.(\d+)\.(\d+)", text or "")
    return (int(m.group(1)), int(m.group(2)), int(m.group(3))) if m else None


def nginx_version() -> "tuple[int, int, int] | None":
    r = shell.run(["nginx", "-v"], check=False, capture=True)
    return parse_nginx_version((r.stderr or "") + (r.stdout or ""))


def version_ge(cur: "tuple[int, int, int] | None",
               target: "tuple[int, int, int]") -> bool:
    return cur is not None and cur >= target


def install_nginx(version: "str | None" = None) -> bool:
    """Обеспечить nginx >= version (по умолчанию NGINX_TARGET_VER).

    Стратегия (по старому коду): системный nginx из дистро не используем,
    ставим сборкой из исходников nginx.org. Возвращает True, если пересобрали.
    """
    target = version or NGINX_TARGET_VER
    rebuilt = False
    # source-сборка перезапишет /etc/nginx/nginx.conf дефолтным — сохраняем
    # текущий (возможно, кастомный) рядом, чтобы было к чему вернуться.
    if os.path.isfile(config.NGINX_MAIN_CONF):
        backup = config.NGINX_MAIN_CONF + ".vwn-backup"
        shutil.copy2(config.NGINX_MAIN_CONF, backup)
        print(f"info: прежний nginx.conf сохранён в {backup}")
    try:
        if version_ge(nginx_version(), _target_tuple(target)):
            print(f"info: nginx уже >= {target}")
            if not _nginx_has_required_modules():
                print("info: в текущем nginx нет нужных модулей (ssl/v2/stream), пересобираем")
                _build_nginx_from_source(target)
                rebuilt = True
        else:
            _build_nginx_from_source(target)
            rebuilt = True
    finally:
        # unit и главный конфиг пишем всегда: source-сборка кладёт свой
        # дефолтный nginx.conf без include conf.d, а падение сборки после
        # `make install` оставило бы сервер с чужим конфигом.
        _write_nginx_unit()
        _write_nginx_main_conf()
        _drop_zero_body_buffer(config.NGINX_LOOPBACK_CONF)
        os.makedirs(config.NGINX_CONF_DIR, exist_ok=True)
        shell.run(["systemctl", "daemon-reload"], check=False)
    return rebuilt


def _drop_zero_body_buffer(path: str) -> None:
    """Убрать client_body_buffer_size 0 из старого конфига.

    nginx 1.31.9+ отвергает нулевое значение, а конфиг на сервере мог быть
    сгенерирован прежней версией vwn. grpc-модуль и так читает тело без буфера.
    """
    try:
        with open(path, "r", encoding="utf-8") as fh:
            lines = fh.readlines()
    except OSError:
        return
    kept = [ln for ln in lines
            if not re.match(r"\s*client_body_buffer_size\s+0\s*;", ln)]
    if len(kept) == len(lines):
        return
    write_atomic(path, "".join(kept), mode=0o644)
    print(f"info: убран client_body_buffer_size 0 из {path}")


def update_nginx(version: "str | None" = None) -> bool:
    """Обновить nginx до version (по умолчанию latest) и перезапустить.

    False — обновлять нечего. Если новый бинарь не проходит `nginx -t`,
    сервис не перезапускаем (старый мастер продолжает работать).
    """
    target = version or latest_nginx_version()
    _drop_zero_body_buffer(config.NGINX_LOOPBACK_CONF)
    if not install_nginx(target):
        return False
    r = shell.run(["nginx", "-t"], check=False, capture=True)
    if r.returncode != 0:
        raise RuntimeError(
            f"nginx -t не прошёл после сборки {target}: "
            f"{(r.stderr or r.stdout or '').strip()[:500]}"
        )
    shell.run(["systemctl", "restart", config.NGINX_SERVICE], check=False)
    return True


_NGINX_UNIT = """[Unit]
Description=nginx - high performance web server
After=network-online.target
Wants=network-online.target

[Service]
Type=forking
PIDFile=/run/nginx.pid
ExecStartPre=/usr/sbin/nginx -t
ExecStart=/usr/sbin/nginx
ExecReload=/usr/sbin/nginx -s reload
ExecStop=/usr/sbin/nginx -s quit
Restart=on-failure

[Install]
WantedBy=multi-user.target
"""


def _write_nginx_unit() -> None:
    """Source-сборка не кладёт systemd-юнит — создаём стандартный nginx.service."""
    path = "/etc/systemd/system/nginx.service"
    if os.path.isfile(path):
        return
    write_atomic(path, _NGINX_UNIT, mode=0o644)


def _write_nginx_main_conf() -> None:
    """Заменяем дефолтный nginx.conf от source-сборки на наш (с include conf.d)."""
    tpl = os.path.join(os.path.dirname(__file__), "..", "data", "nginx_main.conf")
    with open(tpl, "r", encoding="utf-8") as fh:
        content = fh.read()
    write_atomic(config.NGINX_MAIN_CONF, content, mode=0o644)


def _target_tuple(version: str = NGINX_TARGET_VER) -> "tuple[int, int, int]":
    a, b, c = version.split(".")
    return int(a), int(b), int(c)


# Явно включаемые модули, без которых наш конфиг не поднимется. grpc в 1.30+
# включён по умолчанию и в `nginx -V` не фигурирует — его не проверяем.
_REQUIRED_MODULES = ("--with-http_ssl_module",
                     "--with-http_v2_module",
                     "--with-stream")


def _nginx_has_required_modules() -> bool:
    r = shell.run(["nginx", "-V"], check=False, capture=True)
    out = (r.stderr or "") + (r.stdout or "")
    return all(m in out for m in _REQUIRED_MODULES)


def _build_nginx_from_source(version: str = NGINX_TARGET_VER) -> None:
    """Собрать nginx-${version} из исходников (без shell=True).

    Набор модулей сокращён до реально нужных нашему конфигу (ssl/v2/realip/
    grpc/gzip_static/stub_status/stream). Флаги фильтруются по `./configure
    --help`: в 1.30+ часть модулей (grpc, возможно ssl/v2) включена по
    умолчанию и не имеет --with- формы — передавать их нельзя.
    """
    print(f"Сборка nginx {version} из исходников...")
    install_package("build-essential")
    for dep in ("libpcre2-dev", "zlib1g-dev", "libssl-dev"):
        install_package(dep)

    build_dir = tempfile.mkdtemp(prefix="nginx-build-")
    tarball = os.path.join(build_dir, "nginx.tar.gz")
    try:
        shell.run(["curl", "-fL", nginx_src_url(version), "-o", tarball], check=True)
        import tarfile
        with tarfile.open(tarball) as tf:
            tf.extractall(build_dir)  # плоская структура: nginx-VER/*
        src_dir = os.path.join(build_dir, f"nginx-{version}")

        # какие --with-* флаги валидны для этой версии (default-on модули —
        # только --without- форма, их пропускаем, они и так в сборке)
        help_out = subprocess.run(["./configure", "--help"], cwd=src_dir,
                                  capture_output=True, text=True).stdout
        valid = set(re.findall(r"--(?:with|without)-[A-Za-z0-9_=]+", help_out))
        keep = lambda flag: flag in valid

        base = [
            "--prefix=/etc/nginx", "--sbin-path=/usr/sbin/nginx",
            "--modules-path=/usr/lib/nginx/modules",
            "--conf-path=/etc/nginx/nginx.conf",
            "--error-log-path=/var/log/nginx/error.log",
            "--http-log-path=/var/log/nginx/access.log",
            "--pid-path=/run/nginx.pid", "--lock-path=/run/nginx.lock",
            "--http-client-body-temp-path=/var/cache/nginx/client_temp",
            "--http-proxy-temp-path=/var/cache/nginx/proxy_temp",
            "--http-fastcgi-temp-path=/var/cache/nginx/fastcgi_temp",
            "--http-uwsgi-temp-path=/var/cache/nginx/uwsgi_temp",
            "--http-scgi-temp-path=/var/cache/nginx/scgi_temp",
            "--user=www-data", "--group=www-data",
            "--with-compat", "--with-threads",
        ]
        # Только нужное; grpc в 1.30+ — по умолчанию (не имеет --with- формы)
        modules = [
            "--with-http_ssl_module", "--with-http_v2_module",
            "--with-http_realip_module", "--with-http_gzip_static_module",
            "--with-http_stub_status_module",
            "--with-stream", "--with-stream_ssl_module",
            "--with-stream_realip_module", "--with-stream_ssl_preread_module",
        ]
        configure_args = base + [m for m in modules if keep(m)]
        print("configure flags:", " ".join(configure_args))
        subprocess.run(["./configure", *configure_args], cwd=src_dir, check=True)
        subprocess.run(["make", "-j" + str(os.cpu_count() or 1)],
                       cwd=src_dir, check=True)
        subprocess.run(["make", "install"], cwd=src_dir, check=True)
    finally:
        shutil.rmtree(build_dir, ignore_errors=True)

    for d in ("client_temp", "proxy_temp", "fastcgi_temp",
              "uwsgi_temp", "scgi_temp"):
        p = f"/var/cache/nginx/{d}"
        os.makedirs(p, exist_ok=True)
    shell.run(["chown", "-R", "www-data:www-data", "/var/cache/nginx"],
              check=False)

    if not version_ge(nginx_version(), _target_tuple(version)):
        shell.die(f"nginx не собрался в версию >= {version}")


# ── Установка Xray-core (бинарь + geo-базы) ────────────────────────────────
def _xray_arch_tag(arch: str) -> str:
    return {
        "x86_64": "64", "aarch64": "arm64-v8a", "armv7l": "arm32-v7a",
    }.get(arch, "")


def _parse_xray_version(text: str) -> str:
    try:
        data = json.loads(text)
    except (ValueError, TypeError):
        return ""
    if not isinstance(data, dict):
        return ""
    tag = data.get("tag_name", "")
    return tag if isinstance(tag, str) else ""


def _create_xray_user() -> None:
    if shell.run(["id", "xray"], check=False).returncode == 0:
        return
    shell.run(["useradd", "-r", "-s", "/usr/sbin/nologin",
               "-d", config.XRAY_DIR, "xray"], check=False)


MMDB_FILE = "/usr/local/share/GeoLite2-Country.mmdb"
XRAY_GEO_DIR = "/usr/local/share/xray"

def _download_file_atomic(url: str, dest: str, *, conditional: bool,
                          what: str, verb: str = "обновить") -> None:
    """Скачать файл в tmp рядом с dest, проверить размер и заменить атомарно."""
    directory = os.path.dirname(dest) or "."
    os.makedirs(directory, exist_ok=True)
    fd, tmp = tempfile.mkstemp(prefix=f".{os.path.basename(dest)}.",
                               suffix=".tmp", dir=directory)
    os.close(fd)
    try:
        cmd = ["curl", "-fL", "--connect-timeout", "15", "--retry", "2"]
        use_z = conditional and os.path.isfile(dest) and os.path.getsize(dest) > 0
        if use_z:
            cmd += ["-z", dest]
        cmd += ["-o", tmp, url]
        try:
            r = shell.run(cmd, capture=True, check=False)
        except OSError as exc:
            print(f"warn: не удалось {verb} {what}: {exc}")
            return
        if r.returncode != 0:
            detail = ((r.stderr or r.stdout or "") or "").strip()[:200]
            print(f"warn: не удалось {verb} {what}: {detail}")
            return
        if not os.path.isfile(tmp) or os.path.getsize(tmp) == 0:
            if use_z and os.path.isfile(dest) and os.path.getsize(dest) > 0:
                # curl -z: файл не изменился (304) — оставляем существующий.
                return
            print(f"warn: не удалось {verb} {what}: пустой ответ")
            return
        os.chmod(tmp, 0o644)
        os.replace(tmp, dest)
    finally:
        if os.path.exists(tmp):
            try:
                os.remove(tmp)
            except OSError:
                pass


def _install_geo_databases() -> None:
    """Скачать geoip.dat/geosite.dat + GeoLite2-Country.mmdb."""
    os.makedirs(XRAY_GEO_DIR, exist_ok=True)
    base = "https://github.com/Loyalsoldier/v2ray-rules-dat/releases/latest/download"
    for dat in ("geoip.dat", "geosite.dat"):
        _download_file_atomic(f"{base}/{dat}", f"{XRAY_GEO_DIR}/{dat}",
                              conditional=True, what=dat)
    if not (os.path.isfile(MMDB_FILE) and os.path.getsize(MMDB_FILE) > 0):
        _download_file_atomic(
            "https://github.com/P3TERX/GeoLite.mmdb/raw/download/GeoLite2-Country.mmdb",
            MMDB_FILE, conditional=False, what="GeoLite2-Country.mmdb",
            verb="скачать")
    for path in (f"{XRAY_GEO_DIR}/geoip.dat", f"{XRAY_GEO_DIR}/geosite.dat",
                 MMDB_FILE):
        if os.path.isfile(path):
            try:
                os.chmod(path, 0o644)
            except OSError:
                pass


def _xray_service_units() -> list[str]:
    """Юниты активных протоколов xray; пусто, если активно другое ядро."""
    if config.core_name() != "xray":
        return []
    from vwn.cores import registry
    active = set(registry.active_services(registry.get_core("xray")))
    return [
        svc for svc in config.XRAY_SERVICES
        if svc in active
        and os.path.isfile(os.path.join(config.SYSTEMD_DIR, svc + ".service"))
    ]


def install_xray(version: "str | None" = None) -> None:
    """Поставить/обновить бинарь Xray-core + geo-базы.

    Бинарь качается и перезаписывается всегда — и при первой установке,
    и при обновлении (раньше при наличии xray пропускали, из-за чего
    `vwn update-xray` ничего не делал). version=None — latest.
    """
    _create_xray_user()
    tag = _xray_arch_tag(platform.machine())
    if not tag:
        raise RuntimeError(f"Неподдерживаемая архитектура: {platform.machine()}")
    tmp = tempfile.mkdtemp(prefix="xray-")
    new_tmp = None
    stopped: list[str] = []
    backed_up = False
    replaced = False
    match = None
    _old_bin = config.XRAY_BIN + ".old"
    try:
        release = f"download/{version}" if version else "latest/download"
        zip_url = (f"https://github.com/XTLS/Xray-core/releases/{release}/"
                   f"Xray-linux-{tag}.zip")
        zip_path = os.path.join(tmp, "xray.zip")
        try:
            shell.run(["curl", "-fL", "--connect-timeout", "30", "--retry", "2",
                       zip_url, "-o", zip_path], check=True)
        except (subprocess.CalledProcessError, OSError) as exc:
            raise RuntimeError(f"не удалось скачать Xray-core: {exc}") from exc
        try:
            with zipfile.ZipFile(zip_path) as zf:
                zf.extractall(tmp)
        except (zipfile.BadZipFile, OSError) as exc:
            raise RuntimeError(f"не удалось распаковать Xray-core: {exc}") from exc
        bin_src = os.path.join(tmp, "xray")
        if not (os.path.isfile(bin_src) and os.path.getsize(bin_src) > 0):
            raise RuntimeError("не удалось извлечь бинарь xray")

        # Готовим новый бинарь во временном файле рядом с целевым (та же ФС)
        # и проверяем его до остановки сервисов.
        bin_dir = os.path.dirname(config.XRAY_BIN) or "."
        try:
            os.makedirs(bin_dir, exist_ok=True)
            fd, new_tmp = tempfile.mkstemp(prefix=".xray-", dir=bin_dir)
            os.close(fd)
            shutil.copyfile(bin_src, new_tmp)
            os.chmod(new_tmp, 0o755)
        except OSError as exc:
            raise RuntimeError(f"не удалось подготовить бинарь xray: {exc}") from exc
        try:
            probe = shell.run([new_tmp, "version"], capture=True, check=False,
                              timeout=10)
        except OSError as exc:
            raise RuntimeError(f"бинарь xray не запускается: {exc}") from exc
        if probe.returncode != 0:
            detail = (probe.stderr or probe.stdout or "").strip()[:200]
            raise RuntimeError(f"бинарь xray не прошёл проверку: {detail}")
        match = re.search(r"Xray\s+v?([0-9][^\s]*)",
                          (probe.stdout or "") + (probe.stderr or ""))

        # Определяем реально работающие юниты и останавливаем только их.
        active_units: list[str] = []
        for svc in _xray_service_units():
            r = shell.run(["systemctl", "is-active", svc], capture=True,
                          check=False)
            if (r.stdout or "").strip() == "active":
                active_units.append(svc)
        for svc in active_units:
            shell.run(["systemctl", "stop", svc], check=False)
            stopped.append(svc)

        # Старый бинарь сохраняем как .old, новый подменяем атомарно.
        if os.path.exists(config.XRAY_BIN):
            if os.path.exists(_old_bin):
                os.remove(_old_bin)
            os.replace(config.XRAY_BIN, _old_bin)
            backed_up = True
        os.replace(new_tmp, config.XRAY_BIN)
        new_tmp = None
        replaced = True

        # Перезапустить остановленные юниты один раз, чтобы подхватить бинарь
        if stopped:
            shell.run(["systemctl", "daemon-reload"], check=False)
            for svc in stopped:
                shell.run(["systemctl", "restart", svc], check=False)
    except Exception:
        if replaced or backed_up:
            try:
                if backed_up:
                    os.replace(_old_bin, config.XRAY_BIN)
                else:
                    os.remove(config.XRAY_BIN)
            except OSError as exc:
                print(f"warn: не удалось восстановить бинарь xray: {exc}")
        if stopped:
            try:
                shell.run(["systemctl", "daemon-reload"], check=False)
                for svc in stopped:
                    shell.run(["systemctl", "restart", svc], check=False)
            except Exception as exc:
                print(f"warn: не удалось перезапустить сервисы xray: {exc}")
        raise
    finally:
        if new_tmp and os.path.exists(new_tmp):
            try:
                os.remove(new_tmp)
            except OSError:
                pass
        shutil.rmtree(tmp, ignore_errors=True)

    installed = version or (match.group(1) if match else "")
    if installed:
        config.vwn_conf_set("XRAY_VERSION", installed)
    # geo-базы качаем всегда (idempotent; нужны для routing)
    _install_geo_databases()
    # лог-директория для xray (конфиги пишут в /var/log/xray/*.log)
    os.makedirs("/var/log/xray", exist_ok=True)
    for _f in ("reality-error.log", "error.log"):
        _p = os.path.join("/var/log/xray", _f)
        if not os.path.exists(_p):
            open(_p, "a").close()
    shell.run(["chown", "-R", "xray:xray", "/var/log/xray"], check=False)


def uninstall_package(pkg: str) -> None:
    """Единое удаление через PACKAGE_MANAGEMENT_REMOVE (без хардкода apt)."""
    _, pm = _pm()
    shell.run(pm["remove"] + [pkg], check=False)


def setup_swap() -> None:
    """Создать swap-файл, если его нет (размер зависит от RAM)."""
    swap_total = _mem_field("Swap")
    if swap_total and int(swap_total) > 256:
        print("info: swap уже есть, пропускаем")
        return
    ram = int(_mem_field("Mem") or 0)
    swap_mb = 1024 if ram <= 1024 else 2048 if ram <= 2048 else 1024
    print(f"Создаю swap {swap_mb} МБ...")
    swapfile = "/swapfile"
    if not (subprocess.run(["fallocate", "-l", f"{swap_mb}M", swapfile], check=False).returncode == 0 or
            subprocess.run(["dd", "if=/dev/zero", f"of={swapfile}", "bs=1M",
                            f"count={swap_mb}", "status=none"], check=False).returncode == 0):
        print("warn: не удалось создать swap")
        return
    os.chmod(swapfile, 0o600)
    shell.run(["mkswap", swapfile], check=False)
    shell.run(["swapon", swapfile], check=False)
    if not _file_contains("/etc/fstab", swapfile):
        with open("/etc/fstab", "a", encoding="utf-8") as fh:
            fh.write(f"{swapfile} none swap sw 0 0\n")
    shell.run(["sysctl", "-w", "vm.swappiness=10"], check=False)
    if not _file_contains("/etc/sysctl.conf", "vm.swappiness"):
        with open("/etc/sysctl.conf", "a", encoding="utf-8") as fh:
            fh.write("vm.swappiness=10\n")


def _mem_field(kind: str) -> "str | None":
    out = shell.run(["free", "-m"], check=False, capture=True).stdout or ""
    for line in out.splitlines():
        if line.startswith(kind + ":"):
            return line.split()[1]
    return None


def preflight() -> bool:
    """Базовые проверки окружения перед установкой."""
    identify_os()  # shell.die внутри, если менеджер пакетов неподдерживаемый
    import platform
    arch = platform.machine()
    if arch not in ("x86_64", "aarch64", "armv7l"):
        print(f"warn: непроверенная архитектура {arch}")
    if not shell.is_root():
        shell.die("Установка требует прав root (sudo)")
    return True


_DNS_PRESETS = {
    "cloudflare": {
        "name": "Cloudflare",
        "v4": ["1.1.1.1", "1.0.0.1"],
        "v6": ["2606:4700:4700::1111", "2606:4700:4700::1001"],
    },
    "google": {
        "name": "Google",
        "v4": ["8.8.8.8", "8.8.4.4"],
        "v6": ["2001:4860:4860::8888", "2001:4860:4860::8844"],
    },
    "quad9": {
        "name": "Quad9",
        "v4": ["9.9.9.9", "149.112.112.112"],
        "v6": ["2620:fe::fe", "2620:fe::9"],
    },
    "adguard": {
        "name": "AdGuard",
        "v4": ["94.140.14.14", "94.140.15.15"],
        "v6": ["2a10:50c0::ad1", "2a10:50c0::ad2"],
    },
    "opendns": {
        "name": "OpenDNS",
        "v4": ["208.67.222.222", "208.67.220.220"],
        "v6": ["2620:119:35::35", "2620:119:53::53"],
    },
}


def dns_status() -> dict:
    """Текущий DNS из vwn.conf. Возвращает {preset, v4: [primary, fallback], v6: [primary, fallback], custom}."""
    from vwn.core import config
    preset = config.vwn_conf_get("DNS_PRESET") or ""
    v4_primary = config.vwn_conf_get("DNS_V4_PRIMARY") or ""
    v4_fallback = config.vwn_conf_get("DNS_V4_FALLBACK") or ""
    v6_primary = config.vwn_conf_get("DNS_V6_PRIMARY") or ""
    v6_fallback = config.vwn_conf_get("DNS_V6_FALLBACK") or ""
    return {
        "preset": preset,
        "v4": [v4_primary, v4_fallback],
        "v6": [v6_primary, v6_fallback],
    }


def _valid_dns(value: str, version: int) -> str:
    """Вернуть нормализованный IP нужного семейства либо пустую строку."""
    value = (value or "").strip()
    if not value:
        return ""
    try:
        addr = ipaddress.ip_address(value)
    except ValueError:
        return ""
    return str(addr) if addr.version == version else ""


def dns_set(preset: str = "", v4_primary: str = "", v4_fallback: str = "",
            v6_primary: str = "", v6_fallback: str = "") -> None:
    """Сохранить выбор DNS в vwn.conf и сбросить marker для переконфигурации."""
    for value, version, name in ((v4_primary, 4, "v4_primary"),
                                 (v4_fallback, 4, "v4_fallback"),
                                 (v6_primary, 6, "v6_primary"),
                                 (v6_fallback, 6, "v6_fallback")):
        if value and not _valid_dns(value, version):
            raise ValueError(f"Некорректный DNS ({name}): {value!r}")
    from vwn.core import config
    config.vwn_conf_set("DNS_PRESET", preset)
    config.vwn_conf_set("DNS_V4_PRIMARY", v4_primary)
    config.vwn_conf_set("DNS_V4_FALLBACK", v4_fallback)
    config.vwn_conf_set("DNS_V6_PRIMARY", v6_primary)
    config.vwn_conf_set("DNS_V6_FALLBACK", v6_fallback)
    # Сбросить marker чтобы setup_system_dns() применил новые настройки
    marker = "/usr/local/etc/xray/.dns_configured"
    if os.path.isfile(marker):
        os.remove(marker)


def _test_dns_latency(dns: str, timeout: int = 3) -> float:
    """Измерить задержку до DNS-сервера (ms). 9999 если недоступен."""
    r = shell.run(["ping", "-c", "1", "-W", str(timeout), dns],
                  capture=True, check=False, timeout=timeout + 2)
    if r.returncode != 0:
        return 9999
    m = re.search(r"time[=<]\s*([\d.]+)\s*ms", r.stdout or "")
    return float(m.group(1)) if m else 9999


def _pick_best_dns() -> tuple[list[str], list[str]]:
    """Протестировать кандидатов, вернуть (ipv4_list, ipv6_list) по скорости."""
    v4_candidates = [dns for preset_data in _DNS_PRESETS.values()
                     for dns in preset_data["v4"]]
    v6_candidates = [dns for preset_data in _DNS_PRESETS.values()
                     for dns in preset_data["v6"]]
    candidates = ([("v4", d) for d in v4_candidates]
                  + [("v6", d) for d in v6_candidates])

    def measure(item):
        family, dns = item
        return family, dns, _test_dns_latency(dns, timeout=2)

    workers = min(10, len(candidates)) or 1
    with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as ex:
        measured = list(ex.map(measure, candidates))

    v4_results = sorted([(dns, ms) for family, dns, ms in measured
                         if family == "v4" and ms < 9999],
                        key=lambda x: x[1])
    v4_best = [dns for dns, _ in v4_results[:2]]
    if len(v4_best) < 2:
        v4_best = ["1.1.1.1", "9.9.9.9"]

    v6_results = sorted([(dns, ms) for family, dns, ms in measured
                         if family == "v6" and ms < 9999],
                        key=lambda x: x[1])
    v6_best = [dns for dns, _ in v6_results[:2]]

    return v4_best, v6_best


def local_resolver_active() -> bool:
    """True, если на 127.0.0.53:53 реально отвечает локальный резолвер (systemd-resolved).

    Проверяем настоящим UDP-запросом, а не наличием бинарника: на Ubuntu 24.04
    systemd-resolved может быть установлен, но выключен (disabled/inactive).
    """
    query = (b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00"
             b"\x07example\x03com\x00\x00\x01\x00\x01")
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.settimeout(1.0)
            s.connect(("127.0.0.53", 53))
            s.send(query)
            return len(s.recv(512)) > 0
    except OSError:
        return False


def _resolved_active() -> bool:
    return shell.run(["systemctl", "is-active", "--quiet", "systemd-resolved"],
                     check=False).returncode == 0


def setup_system_dns() -> None:
    """Настроить системный DNS (приватные, без логов), поддержка IPv4+IPv6."""
    marker = "/usr/local/etc/xray/.dns_configured"
    if os.path.isfile(marker):
        return

    # Проверить пользовательские настройки из vwn.conf
    st = dns_status()
    primary_v4 = _valid_dns(st["v4"][0], 4)
    fallback_v4 = _valid_dns(st["v4"][1], 4)
    primary_v6 = _valid_dns(st["v6"][0], 6)
    fallback_v6 = _valid_dns(st["v6"][1], 6)
    if primary_v4:
        # Пользователь выбрал DNS — используем его (битые легаси-значения отброшены)
        pass
    else:
        # Автоподбор по скорости
        v4_list, v6_list = _pick_best_dns()
        primary_v4, fallback_v4 = v4_list[0], v4_list[1] if len(v4_list) > 1 else v4_list[0]
        primary_v6 = v6_list[0] if v6_list else ""
        fallback_v6 = v6_list[1] if len(v6_list) > 1 else ""

    # systemd-resolved
    # Ветку resolved выбираем только если сервис реально активен. Раньше хватало
    # наличия бинарника/stub-файла, и при выключенном resolved xray получал
    # 127.0.0.53 первым DNS-сервером, на котором никто не слушает.
    if _resolved_active():
        os.makedirs("/etc/systemd/resolved.conf.d", exist_ok=True)
        dns_line = f"DNS={primary_v4}"
        if primary_v6:
            dns_line += f" {primary_v6}"
        fallback_line = f"FallbackDNS={fallback_v4}"
        if fallback_v6:
            fallback_line += f" {fallback_v6}"
        with open("/etc/systemd/resolved.conf.d/99-vwn-dns.conf", "w", encoding="utf-8") as fh:
            fh.write(
                "[Resolve]\n"
                f"{dns_line}\n"
                f"{fallback_line}\n"
                "Domains=~.\n"
                "DNSSEC=no\n"
                "Cache=yes\n"
                "DNSOverTLS=no\n"
            )
        shell.run(["systemctl", "restart", "systemd-resolved"], check=False)
    else:
        # resolv.conf
        resolv = "/etc/resolv.conf"
        if os.path.islink(resolv):
            os.remove(resolv)
        lines = [
            "# VWN DNS: утечка через DNS хостера заблокирована",
            f"nameserver {primary_v4}",
            f"nameserver {fallback_v4}",
        ]
        if primary_v6:
            lines.append(f"nameserver {primary_v6}")
        if fallback_v6:
            lines.append(f"nameserver {fallback_v6}")
        lines.append("options edns0 trust-ad timeout:1 attempts:1")
        with open(resolv, "w", encoding="utf-8") as fh:
            fh.write("\n".join(lines) + "\n")
        os.chmod(resolv, 0o644)

    os.makedirs(os.path.dirname(marker), exist_ok=True)
    open(marker, "a").close()


def get_server_ip() -> str:
    """Определить внешний IPv4 (не приватный)."""
    urls = ["https://api.ipify.org", "https://ipv4.icanhazip.com",
            "https://checkip.amazonaws.com"]

    def fetch(u: str) -> "str | None":
        try:
            with urllib.request.urlopen(u, timeout=3) as r:
                return r.read().decode().strip()
        except Exception:
            return None

    def valid_ip(ip: "str | None") -> bool:
        return bool(ip and re.match(r"^\d+\.\d+\.\d+\.\d+$", ip)
                    and not re.match(r"^(10\.|172\.(1[6-9]|2[0-9]|3[01])\.|192\.168\.)", ip))

    executor = concurrent.futures.ThreadPoolExecutor(max_workers=len(urls))
    try:
        futures = [executor.submit(fetch, u) for u in urls]
        try:
            for fut in concurrent.futures.as_completed(futures, timeout=4):
                try:
                    ip = fut.result()
                except Exception:
                    continue
                if valid_ip(ip):
                    return ip
        except concurrent.futures.TimeoutError:
            pass
    finally:
        executor.shutdown(wait=False, cancel_futures=True)
    # Фоллбэк: локальный маршрут
    try:
        return subprocess.run(
            ["ip", "route", "get", "8.8.8.8"],
            capture_output=True, text=True, check=False
        ).stdout.split("src")[-1].split()[0].strip() or "UNKNOWN"
    except Exception:
        return "UNKNOWN"


def find_free_port(start: int = 20000, end: int = 20999) -> int:
    """Найти свободный TCP-порт, пробуя забиндить (без зависимости от ss)."""
    for port in range(start, end + 1):
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            try:
                s.bind(("127.0.0.1", port))
                return port
            except OSError:
                continue
    raise ValueError("Свободный порт не найден")


def generate_random_path() -> str:
    """Случайный XHTTP путь: /v2/api/<32 hex>."""
    return "/v2/api/" + secrets.token_hex(16)


_VLESS_ENC_RE = re.compile(
    r"mlkem768x25519plus\.(?:native|xorpub|random)"
    r"\.(?:0rtt|1rtt|\d+s)(?:\.[0-9]+-[0-9]+)*\.[A-Za-z0-9_-]{20,}"
)


def generate_vless_keypair(strict: bool = False) -> "tuple[str | None, str | None]":
    """Сгенерировать VLESS Encryption (decryption, encryption) с ML-KEM-768.

    Возвращает (None, None), если xray недоступен или команда не удалась.
    При strict=True бросает RuntimeError с причиной.
    """
    if not os.path.isfile(config.XRAY_BIN):
        if strict:
            raise RuntimeError("Xray binary not found: " + config.XRAY_BIN)
        return None, None
    try:
        res = shell.run([config.XRAY_BIN, "vlessenc"], capture=True, check=False)
    except Exception as exc:
        if strict:
            raise RuntimeError("xray vlessenc failed to run: " + str(exc))
        return None, None
    rc = getattr(res, "returncode", 1)
    stdout = getattr(res, "stdout", "") or ""
    stderr = getattr(res, "stderr", "") or ""
    if isinstance(stdout, bytes):
        stdout = stdout.decode("utf-8", errors="replace")
    if isinstance(stderr, bytes):
        stderr = stderr.decode("utf-8", errors="replace")
    if rc != 0:
        if strict:
            ver = ""
            try:
                vr = shell.run([config.XRAY_BIN, "version"], capture=True, check=False)
                ver = (vr.stdout or "").strip().splitlines()[0] if vr.stdout else ""
            except Exception:
                pass
            raise RuntimeError(
                "xray vlessenc не поддерживается (rc=%d). Ядро: %s. stderr: %s. "
                "Обновите Xray: vwn update-xray && vwn rebuild"
                % (rc, ver, (stderr or stdout).strip()[:300])
            )
        return None, None
    sections = re.split(r"^Authentication:\s*", stdout, flags=re.M)
    chosen: str | None = None
    for sec in sections:
        if "ML-KEM-768" in sec:
            chosen = sec
            break
    if chosen is None:
        for sec in sections:
            if "X25519" in sec:
                chosen = sec
                break
    if chosen is None:
        chosen = stdout
    dec_m = re.search(r'"decryption":\s*"([^"]+)"', chosen)
    enc_m = re.search(r'"encryption":\s*"([^"]+)"', chosen)
    if not (dec_m and enc_m):
        if strict:
            raise RuntimeError(
                "Не удалось разобрать вывод xray vlessenc. stdout: %s"
                % stdout.strip()[:300]
            )
        return None, None
    decryption = dec_m.group(1)
    encryption = enc_m.group(1)
    if not (_VLESS_ENC_RE.search(decryption) and _VLESS_ENC_RE.search(encryption)):
        if strict:
            raise RuntimeError(
                "Вывод xray vlessenc не совпал с ожидаемым форматом. stdout: %s"
                % stdout.strip()[:300]
            )
        return None, None
    return decryption, encryption


def generate_grpc_service() -> str:
    """Случайный serviceName gRPC: svc<24 hex> (один сегмент, без "/")."""
    return "svc" + secrets.token_hex(12)


def _file_contains(path: str, needle: str) -> bool:
    if not os.path.isfile(path):
        return False
    with open(path, encoding="utf-8") as fh:
        return needle in fh.read()


if __name__ == "__main__":
    assert generate_random_path().startswith("/v2/api/")
    assert "/" not in generate_grpc_service()
    assert 50001 == find_free_port(50001, 50001)
    print("system: OK")
