"""Валидация ввода (порт / домен / URL)."""

import re

# Обычные DNS-имена и punycode-метки (xn--...), в т.ч. TLD. Raw Unicode не
# принимаем: IDN должен быть заранее переведён в punycode (idna).
DOMAIN_RE = re.compile(
    r"^(?=.{1,253}$)(?:[A-Za-z0-9_](?:[A-Za-z0-9_-]{0,61}[A-Za-z0-9_])?\.)+"
    r"(?:[A-Za-z]{2,}|xn--[A-Za-z0-9-]{1,59}[A-Za-z0-9])$"
)
# ИСПРАВЛЕНИЕ бага 2.1: оригинал требовал пробел после 1-го символа хоста
# (^https://[a-zA-Z0-9] ) и всегда падал. Корректный шаблон без пробела.
_URL_LABEL = r"[A-Za-z0-9_](?:[A-Za-z0-9_-]{0,61}[A-Za-z0-9_])?"
URL_RE = re.compile(
    r"^https://" + _URL_LABEL + r"(?:\." + _URL_LABEL + r")*"
    r"(?:/[A-Za-z0-9._/-]*)?$"
)
PORT_RE = re.compile(r"^[0-9]+$")
# serviceName gRPC — ОДИН сегмент пути: без "/" (Xray считает имя с ведущим "/"
# собственным путём), без пробелов и символов, требующих экранирования в URL/nginx.
GRPC_SERVICE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$")


def validate_port(value, min_v: int = 1, max_v: int = 65535) -> int:
    if not PORT_RE.fullmatch(str(value)):
        raise ValueError(f"Порт должен быть числом: {value!r}")
    v = int(value)
    if not (min_v <= v <= max_v):
        raise ValueError(f"Порт {v} вне диапазона {min_v}-{max_v}")
    return v


def validate_domain(value: str) -> str:
    if not DOMAIN_RE.fullmatch(value or ""):
        raise ValueError(f"Некорректный домен: {value!r}")
    return value


def validate_grpc_service(value: str) -> str:
    """Нормализовать и проверить serviceName gRPC ("/name/" → "name")."""
    name = (value or "").strip().strip("/")
    if not GRPC_SERVICE_RE.fullmatch(name):
        raise ValueError(
            f"Некорректный serviceName: {value!r} (латиница, цифры, _ . -; до 64 символов)")
    if "/sub".startswith("/" + name):
        raise ValueError(
            f"serviceName {name!r} конфликтует с зарезервированным /sub")
    return name


def validate_url(value: str) -> str:
    if not URL_RE.fullmatch(value or ""):
        raise ValueError(f"URL должен быть https://... : {value!r}")
    return value


if __name__ == "__main__":
    assert validate_port(443) == 443
    assert validate_port("8443", 443, 65535) == 8443
    try:
        validate_port(70000)
        raise SystemExit("BUG: порт вне диапазона принят")
    except ValueError:
        pass
    assert validate_domain("vpn.example.com") == "vpn.example.com"
    assert validate_grpc_service("/abc.D-1_x/") == "abc.D-1_x"
    for bad in ("", "a/b", "a b", ".x", "a" * 65):
        try:
            validate_grpc_service(bad)
            raise SystemExit(f"BUG: serviceName {bad!r} принят")
        except ValueError:
            pass
    assert validate_url("https://www.openstreetmap.org/") == "https://www.openstreetmap.org/"
    try:
        validate_url("https://a b")  # пробел недопустим
        raise SystemExit("BUG: URL с пробелом принят")
    except ValueError:
        pass
    print("validate: OK")
