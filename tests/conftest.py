import pytest

from vwn.modules import xray
from vwn.core import config, system


_VALID_DEC = "mlkem768x25519plus.native.600s.100-111-1111.75-0-111.50-0-3333." + "a" * 24
_VALID_ENC = "mlkem768x25519plus.native.0rtt.100-111-1111.75-0-111.50-0-3333." + "b" * 24

@pytest.fixture(autouse=True)
def _isolate_config(tmp_path, monkeypatch):
    from vwn.modules import users as _users

    monkeypatch.setattr(config, "XRAY_DIR", str(tmp_path / "xray"))
    monkeypatch.setattr(_users, "USERS_FILE", str(tmp_path / "xray" / "users.conf"))
    monkeypatch.setattr(_users, "SUB_DIR", str(tmp_path / "xray" / "sub"))
    monkeypatch.setattr(config, "MIHOMO_DIR", str(tmp_path / "mihomo"))
    monkeypatch.setattr(config, "KEYSTORE", str(tmp_path / "xray" / "keys.env"))
    # Не зависеть от установленного в системе xray (он строго валидирует
    # тестовые заглушки ключей вроде "PRIV").
    monkeypatch.setattr(config, "XRAY_BIN", str(tmp_path / "xray-bin"))


@pytest.fixture(autouse=True)
def _stub_vless_keypair(monkeypatch):
    monkeypatch.setattr(xray, "generate_vless_keypair", lambda strict=False: (_VALID_DEC, _VALID_ENC))
    monkeypatch.setattr(system, "generate_vless_keypair", lambda strict=False: (_VALID_DEC, _VALID_ENC))