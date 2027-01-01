"""Tests for shared country list helpers."""

import json
import os

from vwn.core import config
from vwn.modules import _countries


def test_country_name_utf8_and_fallback(monkeypatch, tmp_path):
    tab = tmp_path / "iso3166.tab"
    tab.write_text(
        "# comment\n"
        "AX\tÅland Islands\n"
        "DE\tGermany\n"
        "badline without tab\n",
        encoding="utf-8",
    )
    monkeypatch.setattr(_countries, "ISO3166_FILE", str(tab))
    assert _countries.country_name("AX") == "Åland Islands"
    assert _countries.country_name("de") == "Germany"
    assert _countries.country_name("ZZ") == "ZZ"


def test_country_name_missing_file_falls_back_to_code(monkeypatch, tmp_path):
    monkeypatch.setattr(_countries, "ISO3166_FILE",
                        str(tmp_path / "missing.tab"))
    assert _countries.country_name("DE") == "DE"


def test_country_name_invalid_utf8_falls_back(monkeypatch, tmp_path):
    tab = tmp_path / "bad.tab"
    tab.write_bytes(b"DE\t\xff\xfe\n")
    monkeypatch.setattr(_countries, "ISO3166_FILE", str(tab))
    assert _countries.country_name("DE") == "DE"


def test_country_name_missing_file_warns_once_and_reloads_later(
        monkeypatch, tmp_path, capsys):
    tab = tmp_path / "late.tab"
    monkeypatch.setattr(_countries, "ISO3166_FILE", str(tab))
    assert _countries.country_name("DE") == "DE"
    out = capsys.readouterr().out
    assert "Не удалось прочитать названия стран" in out
    assert str(tab) in out.replace("\n", "")
    assert _countries.country_name("US") == "US"
    assert capsys.readouterr().out == ""
    tab.write_text("DE\tGermany\nUS\tUnited States\n", encoding="utf-8")
    assert _countries.country_name("DE") == "Germany"


def test_countries_from_codes_normalizes_filters_sorts(monkeypatch, tmp_path):
    tab = tmp_path / "iso3166.tab"
    tab.write_text("DE\tGermany\nUS\tUnited States\n", encoding="utf-8")
    monkeypatch.setattr(_countries, "ISO3166_FILE", str(tab))
    result = _countries.countries_from_codes(
        ["us", "DE", "de", "bad", "U", "123", "ZZ"])
    assert result == [("DE", "Germany"), ("US", "United States"),
                      ("ZZ", "ZZ")]


def test_cache_path_uses_config_xray_dir(tmp_path):
    assert _countries.cache_path("x.json") == os.path.join(
        config.XRAY_DIR, "x.json")


def test_cache_roundtrip_and_mode(monkeypatch, tmp_path):
    monkeypatch.setattr(_countries.time, "time", lambda: 1_000_000)
    path = str(tmp_path / "cache.json")
    _countries.write_country_cache(path, ["us", "DE", "DE"])
    data = json.loads(open(path, encoding="utf-8").read())
    assert data == {"updated": 1_000_000, "codes": ["DE", "US"]}
    assert os.stat(path).st_mode & 0o777 == 0o644
    assert not list(tmp_path.glob(".*.tmp"))
    codes, fresh = _countries.read_country_cache(path)
    assert codes == ["DE", "US"]
    assert fresh is True


def test_cache_ttl_boundary(monkeypatch, tmp_path):
    path = str(tmp_path / "cache.json")
    with open(path, "w", encoding="utf-8") as fh:
        json.dump({"updated": 1000, "codes": ["DE"]}, fh)
    monkeypatch.setattr(_countries.time, "time",
                        lambda: 1000 + _countries.TTL_COUNTRY_CACHE - 1)
    assert _countries.read_country_cache(path) == (["DE"], True)
    monkeypatch.setattr(_countries.time, "time",
                        lambda: 1000 + _countries.TTL_COUNTRY_CACHE)
    assert _countries.read_country_cache(path) == (["DE"], False)


def test_cache_future_timestamp_not_fresh(monkeypatch, tmp_path):
    path = str(tmp_path / "cache.json")
    with open(path, "w", encoding="utf-8") as fh:
        json.dump({"updated": 2000, "codes": ["DE"]}, fh)
    monkeypatch.setattr(_countries.time, "time", lambda: 1000)
    assert _countries.read_country_cache(path) == (["DE"], False)


def test_cache_invalid_contents(tmp_path):
    path = tmp_path / "cache.json"
    assert _countries.read_country_cache(str(path)) == (None, False)
    for content in (
        "{not json",
        "[]",
        json.dumps({"updated": "x", "codes": ["DE"]}),
        json.dumps({"updated": True, "codes": ["DE"]}),
        json.dumps({"updated": 1, "codes": "DE"}),
        json.dumps({"updated": 1, "codes": ["DE", "bad"]}),
        json.dumps({"updated": 1, "codes": [1]}),
    ):
        path.write_text(content, encoding="utf-8")
        assert _countries.read_country_cache(str(path)) == (None, False)
