"""Рендер шаблонов конфигов (замена __KEY__ на значение)."""

import re
from pathlib import Path

from vwn.core.atomic import write_atomic

_PLACEHOLDER_RE = re.compile(r"__([A-Z0-9_]+)__")


def render_config(template: str, output: str, mapping: dict,
                  mode: "int | None" = None) -> None:
    """Подставить пары KEY→VALUE в шаблон, записать в output.

    В шаблоне плейсхолдеры вида __PORT__, __UUID__ и т.п. Замена
    однопроходная: значения из mapping не подставляются повторно.
    Работает с любым содержимым (слэши, '&', переносы строк) — без shell-экранирования.
    """
    content = Path(template).read_text(encoding="utf-8")
    content = _PLACEHOLDER_RE.sub(
        lambda m: str(mapping[m.group(1)]) if m.group(1) in mapping else m.group(0),
        content,
    )
    write_atomic(output, content, mode=mode)


if __name__ == "__main__":
    from pathlib import Path as _P
    import tempfile

    with tempfile.TemporaryDirectory() as d:
        tpl = _P(d) / "t.txt"
        tpl.write_text("port=__PORT__\npath=__PATH__\nx=__PORT__", encoding="utf-8")
        out = _P(d) / "o.txt"
        render_config(str(tpl), str(out), {"PORT": "50001", "PATH": "/v2/api/ab&cd"})
        res = out.read_text(encoding="utf-8")
        assert res == "port=50001\npath=/v2/api/ab&cd\nx=50001", res
    print("render_config: OK")
