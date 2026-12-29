"""Атомарная запись файлов с политикой прав VWNpy."""

import os
import tempfile


def _service_group(path: str) -> "str | None":
    """Группа-владелец конфига: xray для Xray-JSON, mihomo для YAML mihomo."""
    from vwn.core import config

    base = os.path.basename(path)
    plain = base[:-len(".disabled")] if base.endswith(".disabled") else base
    if (os.path.dirname(path) == config.XRAY_DIR
            and plain in config.XRAY_CONFIG_FILES):
        return "xray"
    for name in config.MIHOMO_CONFIG_FILES:
        key = name.rsplit(".", 1)[0]
        if path == os.path.join(config.MIHOMO_DIR, key, name):
            return "mihomo"
    return None


def write_atomic(path: str, content: "str | bytes", mode: "int | None" = None) -> None:
    """Записать файл через уникальный tmp в его каталоге и os.replace.

    Конфиги Xray (XRAY_CONFIG_FILES в XRAY_DIR) и mihomo YAML получают 0640
    root:xray / root:mihomo — сервисы работают под User=xray / User=mihomo;
    остальные файлы — 0600. Явный mode переопределяет только права доступа;
    владелец-группа сервиса выставляется всегда, в т.ч. при восстановлении
    снимков с явным mode. Режим выставляется на tmp до replace, окна с
    ослабленными правами нет.
    """
    group = _service_group(path)
    if mode is None:
        mode = 0o640 if group else 0o600
    data = content.encode("utf-8") if isinstance(content, str) else content
    directory = os.path.dirname(path) or "."
    os.makedirs(directory, exist_ok=True)
    fd, tmp = tempfile.mkstemp(prefix=f".{os.path.basename(path)}.",
                               suffix=".tmp", dir=directory)
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
            if group:
                try:
                    import grp
                    gid = grp.getgrnam(group).gr_gid
                except (ImportError, KeyError):
                    gid = None
                if gid is not None:
                    try:
                        os.fchown(fh.fileno(), -1, gid)
                    except OSError:
                        pass
            os.fchmod(fh.fileno(), mode)
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise
