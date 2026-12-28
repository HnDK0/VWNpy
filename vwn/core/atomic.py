"""Атомарная запись файлов с политикой прав VWNpy."""

import os
import tempfile


def write_atomic(path: str, content: "str | bytes", mode: "int | None" = None) -> None:
    """Записать файл через уникальный tmp в его каталоге и os.replace.

    Конфиги Xray (XRAY_CONFIG_FILES в XRAY_DIR) получают 0640 root:xray —
    сервисы работают под User=xray; остальные файлы — 0600. Явный mode
    переопределяет политику (например, 0644 для подписок, читаемых nginx).
    Режим выставляется на tmp до replace, окна с ослабленными правами нет.
    """
    from vwn.core import config

    xray_json = False
    if mode is None:
        base = os.path.basename(path)
        plain = base[:-len(".disabled")] if base.endswith(".disabled") else base
        xray_json = (os.path.dirname(path) == config.XRAY_DIR
                     and plain in config.XRAY_CONFIG_FILES)
        mode = 0o640 if xray_json else 0o600
    data = content.encode("utf-8") if isinstance(content, str) else content
    directory = os.path.dirname(path) or "."
    os.makedirs(directory, exist_ok=True)
    fd, tmp = tempfile.mkstemp(prefix=f".{os.path.basename(path)}.",
                               suffix=".tmp", dir=directory)
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
            if xray_json:
                try:
                    import grp
                    gid = grp.getgrnam("xray").gr_gid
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
