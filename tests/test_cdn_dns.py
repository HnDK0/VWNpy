"""Gcore DNS API: zone lookup, rrset snapshot/CNAME/restore, manual."""

import pytest

from vwn.modules import cdn_dns


class FakeApi:
    def __init__(self):
        self.calls = []
        self.responses = []

    def request(self, method, path, data=None, params=None):
        self.calls.append((method, path, data, params))
        if self.responses:
            return self.responses.pop(0)
        return None


def test_find_zone_walks_labels():
    api = FakeApi()
    api.responses = [[], [{"name": "example.com"}]]
    client = cdn_dns.GcoreDnsClient(api=api)
    assert client.find_zone("cdn.example.com") == "example.com"
    assert api.calls[0][0] == "GET"
    assert api.calls[0][1] == "/dns/v2/zones"
    assert api.calls[0][3] == {"name": "cdn.example.com",
                              "exact_match": "true"}
    assert api.calls[1][3] == {"name": "example.com",
                              "exact_match": "true"}


def test_find_zone_missing_raises():
    api = FakeApi()
    api.responses = [[], [], []]
    with pytest.raises(cdn_dns.DnsError):
        cdn_dns.GcoreDnsClient(api=api).find_zone("cdn.example.com")


def test_snapshot_apex_filters_a_aaaa_cname():
    api = FakeApi()
    api.responses = [{"results": [
        {"name": "cdn.example.com", "type": "A", "ttl": 60,
         "resource_records": [{"content": ["1.2.3.4"]}]},
        {"name": "cdn.example.com", "type": "TXT", "ttl": 60,
         "resource_records": []},
        {"name": "www.cdn.example.com", "type": "A", "ttl": 60,
         "resource_records": []},
        {"name": "cdn.example.com", "type": "AAAA", "ttl": 60,
         "resource_records": [{"content": ["::1"]}]},
    ]}]
    client = cdn_dns.GcoreDnsClient(api=api)
    snap = cdn_dns.snapshot_apex(client, "cdn.example.com",
                                 "cdn.example.com")
    assert [r["type"] for r in snap] == ["A", "AAAA"]


def test_put_cname_exact_path_and_body():
    api = FakeApi()
    client = cdn_dns.GcoreDnsClient(api=api)
    cdn_dns.put_cname(client, "cdn.example.com", "cdn.example.com",
                      "cl-test.gcorecdn.com")
    method, path, data, _params = api.calls[0]
    assert method == "PUT"
    assert path == "/dns/v2/zones/cdn.example.com/cdn.example.com/CNAME"
    assert data == {
        "resource_records": [
            {"content": ["cl-test.gcorecdn.com"], "enabled": True}],
        "ttl": 300,
    }


def test_apply_cname_snapshot_confirm_delete_and_warning():
    api = FakeApi()
    # snapshot GET; current conflicts GET; PUT response
    api.responses = [
        [{"name": "cdn.example.com", "type": "A", "ttl": 60,
          "resource_records": [{"content": ["1.2.3.4"], "enabled": True}]}],
        [{"name": "cdn.example.com", "type": "A", "ttl": 60,
          "resource_records": [{"content": ["1.2.3.4"], "enabled": True}]}],
        None,
        {"warning": "cname_on_apex"},
    ]
    client = cdn_dns.GcoreDnsClient(api=api)
    seen = {}

    def confirm(records):
        seen["records"] = records
        return True

    saved = []
    res = cdn_dns.apply_cname(
        client, "cdn.example.com", "cdn.example.com",
        "cl-test.gcorecdn.com", confirm_delete=confirm,
        on_snapshot=lambda snap: saved.append(list(snap)))
    assert seen["records"][0]["type"] == "A"
    assert saved and saved[0][0]["type"] == "A"
    methods = [(m, p) for m, p, _d, _q in api.calls]
    assert ("DELETE",
            "/dns/v2/zones/cdn.example.com/cdn.example.com/A") in methods
    assert ("PUT",
            "/dns/v2/zones/cdn.example.com/cdn.example.com/CNAME") in methods
    assert res["warnings"] == ["cname_on_apex"]
    assert res["deleted"] == ["A"]


def test_apply_cname_declined_and_missing_confirm():
    api = FakeApi()
    conflict = [{"name": "cdn.example.com", "type": "A", "ttl": 60,
                 "resource_records": []}]
    api.responses = [conflict, conflict]
    client = cdn_dns.GcoreDnsClient(api=api)
    with pytest.raises(cdn_dns.DnsError):
        cdn_dns.apply_cname(client, "cdn.example.com",
                            "cdn.example.com", "cl.gcorecdn.com",
                            confirm_delete=lambda r: False)
    api.responses = [conflict, conflict]
    with pytest.raises(cdn_dns.DnsError):
        cdn_dns.apply_cname(client, "cdn.example.com",
                            "cdn.example.com", "cl.gcorecdn.com")
    assert not any(m in ("DELETE", "PUT") for m, *_ in api.calls)


def test_restore_snapshot_deletes_current_and_puts_saved():
    api = FakeApi()
    api.responses = [
        [{"name": "cdn.example.com", "type": "CNAME", "ttl": 300,
          "resource_records": [{"content": ["cl.gcorecdn.com"]}]}],
    ]
    client = cdn_dns.GcoreDnsClient(api=api)
    cdn_dns.restore_snapshot(
        client, "cdn.example.com", "cdn.example.com",
        [{"name": "cdn.example.com", "type": "A", "ttl": 60,
          "resource_records": [{"content": ["1.2.3.4"], "enabled": True}]}])
    methods = [(m, p) for m, p, _d, _q in api.calls]
    assert ("DELETE",
            "/dns/v2/zones/cdn.example.com/cdn.example.com/CNAME") in methods
    assert ("PUT",
            "/dns/v2/zones/cdn.example.com/cdn.example.com/A") in methods
    put_body = [d for m, _p, d, _q in api.calls if m == "PUT"][0]
    assert put_body["ttl"] == 60


def test_manual_instructions_and_public_dns(monkeypatch):
    text = cdn_dns.manual_instructions("cdn.example.com",
                                       "cl.gcorecdn.com")
    assert "CNAME cl.gcorecdn.com" in text
    assert "cdn.example.com" in text

    class R:
        def __init__(self, out):
            self.returncode = 0
            self.stdout = out
            self.stderr = ""

    calls = []

    def fake_run(cmd, *a, **k):
        calls.append(list(cmd))
        if "CNAME" in cmd:
            return R("cl.gcorecdn.com.\n")
        return R("203.0.113.53\n")

    monkeypatch.setattr(cdn_dns.shell, "run", fake_run)
    assert cdn_dns.check_public_dns("cdn.example.com",
                                    "cl.gcorecdn.com") is True
    assert any("CNAME" in c for c in calls)

    monkeypatch.setattr(cdn_dns.shell, "run", lambda *a, **k: R(""))
    assert cdn_dns.check_public_dns("cdn.example.com",
                                    "cl.gcorecdn.com") is False


def test_check_public_dns_target_strict_and_a_fallback(monkeypatch):
    class R:
        def __init__(self, out):
            self.returncode = 0
            self.stdout = out
            self.stderr = ""

    calls = []

    def run_with(cname_out, a_out):
        def fake_run(cmd, *a, **k):
            calls.append(list(cmd))
            if "CNAME" in cmd:
                return R(cname_out)
            return R(a_out)
        return fake_run

    # чужой CNAME + A → False (не проваливаемся в A)
    monkeypatch.setattr(cdn_dns.shell, "run",
                        run_with("other.gcorecdn.com.\n", "203.0.113.53\n"))
    assert cdn_dns.check_public_dns(
        "cdn.example.com", "cl-test.gcorecdn.com") is False
    # CNAME не вернулся вовсе + A → True
    calls.clear()
    monkeypatch.setattr(cdn_dns.shell, "run",
                        run_with("", "203.0.113.53\n"))
    assert cdn_dns.check_public_dns(
        "cdn.example.com", "cl-test.gcorecdn.com") is True
    # совпал CNAME → True
    calls.clear()
    monkeypatch.setattr(cdn_dns.shell, "run",
                        run_with("cl-test.gcorecdn.com.\n", ""))
    assert cdn_dns.check_public_dns(
        "cdn.example.com", "cl-test.gcorecdn.com") is True
    assert len(calls) == 1  # A не запрашивался


def test_check_public_ns(monkeypatch):
    class R:
        def __init__(self, out):
            self.returncode = 0
            self.stdout = out
            self.stderr = ""

    monkeypatch.setattr(
        cdn_dns.shell, "run",
        lambda *a, **k: R("ns1.gcorelabs.net.\nns2.gcdn.services.\n"))
    ok, ns = cdn_dns.check_public_ns("cdn.example.com")
    assert ok is True and ns == ["ns1.gcorelabs.net", "ns2.gcdn.services"]

    monkeypatch.setattr(cdn_dns.shell, "run",
                        lambda *a, **k: R("ns1.other-dns.example.\n"))
    ok, ns = cdn_dns.check_public_ns("cdn.example.com")
    assert ok is False and ns == ["ns1.other-dns.example"]

    monkeypatch.setattr(cdn_dns.shell, "run", lambda *a, **k: R(""))
    ok, ns = cdn_dns.check_public_ns("cdn.example.com")
    assert ok is False and ns == []


def test_snapshot_apex_excludes_our_cname_but_keeps_foreign():
    api = FakeApi()
    api.responses = [[
        {"name": "cdn.example.com", "type": "CNAME", "ttl": 300,
         "resource_records": [{"content": ["cl-test.gcorecdn.com"],
                               "enabled": True}]},
        {"name": "cdn.example.com", "type": "A", "ttl": 60,
         "resource_records": [{"content": ["1.2.3.4"], "enabled": True}]},
    ]]
    client = cdn_dns.GcoreDnsClient(api=api)
    snap = cdn_dns.snapshot_apex(
        client, "cdn.example.com", "cdn.example.com",
        exclude_target="cl-test.gcorecdn.com")
    assert [r["type"] for r in snap] == ["A"]
    api.responses = [[
        {"name": "cdn.example.com", "type": "CNAME", "ttl": 300,
         "resource_records": [{"content": ["foreign.example"],
                               "enabled": True}]},
    ]]
    snap2 = cdn_dns.snapshot_apex(
        client, "cdn.example.com", "cdn.example.com",
        exclude_target="cl-test.gcorecdn.com")
    assert [r["type"] for r in snap2] == ["CNAME"]


def test_apply_cname_existing_target_cname_not_in_snapshot_and_restore():
    api = FakeApi()
    existing_target_cname = {
        "name": "cdn.example.com", "type": "CNAME", "ttl": 300,
        "resource_records": [{"content": ["cl-test.gcorecdn.com"],
                              "enabled": True}]}
    # snapshot GET, conflicts GET (none), PUT response
    api.responses = [[existing_target_cname], [], None]
    client = cdn_dns.GcoreDnsClient(api=api)
    saved = []
    res = cdn_dns.apply_cname(
        client, "cdn.example.com", "cdn.example.com",
        "cl-test.gcorecdn.com", on_snapshot=lambda s: saved.append(s))
    assert res["snapshot"] == [] and saved == [[]]
    # restore пустого снимка удаляет текущий CNAME и не оставляет его
    api.rrsets = None
    api2 = FakeApi()
    api2.responses = [[existing_target_cname]]
    client2 = cdn_dns.GcoreDnsClient(api=api2)
    cdn_dns.restore_snapshot(client2, "cdn.example.com",
                             "cdn.example.com", res["snapshot"])
    methods = [(m, p) for m, p, _d, _q in api2.calls]
    assert ("DELETE",
            "/dns/v2/zones/cdn.example.com/cdn.example.com/CNAME") in methods
    assert not any(m == "PUT" for m, _p in methods)


def test_restore_snapshot_foreign_current_not_lost_without_target():
    snapshot = [
        {"name": "cdn.example.com", "type": "CNAME", "ttl": 300,
         "resource_records": [{"content": ["foreign.example"],
                               "enabled": True}]},
    ]
    api = FakeApi()
    api.responses = [[{
        "name": "cdn.example.com", "type": "CNAME", "ttl": 300,
        "resource_records": [{"content": ["foreign.example"]}],
    }]]
    client = cdn_dns.GcoreDnsClient(api=api)
    cdn_dns.restore_snapshot(client, "cdn.example.com", "cdn.example.com",
                             snapshot)
    puts = [c for c in api.calls if c[0] == "PUT"]
    assert len(puts) == 1
    assert puts[0][2]["resource_records"][0]["content"] == ["foreign.example"]


class _DnsFake:
    def __init__(self, rrsets=None, fail_put_a=False):
        self.rrsets = list(rrsets or [])
        self.calls = []
        self.fail_put_a = fail_put_a

    def get_rrsets(self, zone):
        self.calls.append(("GET", zone))
        return [dict(r) for r in self.rrsets]

    def put_rrset(self, zone, name, rtype, resource_records, ttl=300,
                  meta=None):
        self.calls.append(("PUT", zone, name, rtype,
                           list(resource_records), ttl, meta))
        if rtype == "A" and self.fail_put_a:
            raise RuntimeError("PUT A failed")
        self.rrsets = [r for r in self.rrsets
                       if not (r.get("name") == name
                               and str(r.get("type")).upper() == rtype)]
        item = {"name": name, "type": rtype, "ttl": ttl,
                "resource_records": list(resource_records)}
        if meta is not None:
            item["meta"] = meta
        self.rrsets.append(item)
        return {}

    def delete_rrset(self, zone, name, rtype):
        self.calls.append(("DELETE", zone, name, rtype))
        self.rrsets = [r for r in self.rrsets
                       if not (r.get("name") == name
                               and str(r.get("type")).upper() == rtype)]


def test_put_a_and_apply_a_from_cname():
    target = "cl-test.gcorecdn.com"
    dns = _DnsFake(rrsets=[{
        "name": "cdn.example.com", "type": "CNAME", "ttl": 300,
        "resource_records": [{"content": [target], "enabled": True}]}])
    res = cdn_dns.apply_a(dns, "cdn.example.com", "cdn.example.com",
                          "5.5.5.5", target=target)
    assert res["ip"] == "5.5.5.5"
    delete = [c for c in dns.calls if c[0] == "DELETE"]
    assert any(c[3] == "CNAME" for c in delete)
    put = [c for c in dns.calls if c[0] == "PUT"][-1]
    assert put[3] == "A"
    assert put[4] == [{"content": ["5.5.5.5"], "enabled": True}]
    assert put[5] == 300
    assert [r["type"] for r in dns.rrsets] == ["A"]
    assert dns.rrsets[0]["resource_records"][0]["content"] == ["5.5.5.5"]


def test_apply_a_a_to_a_single_put_no_delete():
    dns = _DnsFake(rrsets=[{
        "name": "cdn.example.com", "type": "A", "ttl": 300,
        "resource_records": [{"content": ["5.5.5.5"], "enabled": True}]}])
    res = cdn_dns.apply_a(dns, "cdn.example.com", "cdn.example.com",
                          "6.6.6.6", target="cl-test.gcorecdn.com",
                          managed_ip="5.5.5.5")
    assert res["ip"] == "6.6.6.6"
    assert not any(c[0] == "DELETE" for c in dns.calls)
    puts = [c for c in dns.calls if c[0] == "PUT"]
    assert len(puts) == 1 and puts[0][3] == "A"
    assert dns.rrsets[0]["resource_records"][0]["content"] == ["6.6.6.6"]


def test_apply_a_conflicts_require_confirm_and_deletes_aaaa():
    rr = [
        {"name": "cdn.example.com", "type": "A", "ttl": 60,
         "resource_records": [{"content": ["9.9.9.9"], "enabled": True}]},
        {"name": "cdn.example.com", "type": "AAAA", "ttl": 60,
         "resource_records": [{"content": ["::1"], "enabled": True}]},
    ]
    dns = _DnsFake(rrsets=rr)
    with pytest.raises(cdn_dns.DnsError, match="подтверждение"):
        cdn_dns.apply_a(dns, "cdn.example.com", "cdn.example.com",
                        "5.5.5.5", target="cl.gcorecdn.com")
    assert not any(c[0] in ("DELETE", "PUT") for c in dns.calls)
    dns = _DnsFake(rrsets=rr)
    with pytest.raises(cdn_dns.DnsError, match="отменено"):
        cdn_dns.apply_a(dns, "cdn.example.com", "cdn.example.com",
                        "5.5.5.5", target="cl.gcorecdn.com",
                        confirm_delete=lambda records: False)
    assert not any(c[0] in ("DELETE", "PUT") for c in dns.calls)
    dns = _DnsFake(rrsets=rr)
    seen = []
    cdn_dns.apply_a(dns, "cdn.example.com", "cdn.example.com",
                    "5.5.5.5", target="cl.gcorecdn.com",
                    confirm_delete=lambda records: seen.append(records) or True)
    assert seen and {r["type"] for r in seen[0]} == {"A", "AAAA"}
    deletes = [c for c in dns.calls if c[0] == "DELETE"]
    assert {c[3] for c in deletes} == {"A", "AAAA"}
    assert [r["type"] for r in dns.rrsets] == ["A"]


def test_apply_a_put_failure_restores_cname_target():
    target = "cl-test.gcorecdn.com"
    dns = _DnsFake(rrsets=[{
        "name": "cdn.example.com", "type": "CNAME", "ttl": 300,
        "resource_records": [{"content": [target], "enabled": True}]}],
        fail_put_a=True)
    with pytest.raises(RuntimeError, match="PUT A failed"):
        cdn_dns.apply_a(dns, "cdn.example.com", "cdn.example.com",
                        "5.5.5.5", target=target)
    puts = [c for c in dns.calls if c[0] == "PUT"]
    assert [c[3] for c in puts] == ["A", "CNAME"]
    assert puts[-1][4] == [{"content": [target], "enabled": True}]
    assert dns.rrsets and dns.rrsets[0]["type"] == "CNAME"


def test_apply_a_readback_mismatch_raises():
    class BadReadback(_DnsFake):
        def put_rrset(self, zone, name, rtype, resource_records, ttl=300,
                      meta=None):
            self.calls.append(("PUT", zone, name, rtype,
                               list(resource_records), ttl, meta))
            return {}

    dns = BadReadback()
    with pytest.raises(cdn_dns.DnsError, match="Readback"):
        cdn_dns.apply_a(dns, "cdn.example.com", "cdn.example.com",
                        "5.5.5.5", target="cl-test.gcorecdn.com")


def test_check_public_a_strict(monkeypatch):
    class R:
        def __init__(self, out):
            self.returncode = 0
            self.stdout = out
            self.stderr = ""

    def run_with(a_out="5.5.5.5\n", cname_out="", aaaa_out=""):
        def fake_run(cmd, *a, **k):
            if "CNAME" in cmd:
                return R(cname_out)
            if "AAAA" in cmd:
                return R(aaaa_out)
            return R(a_out)
        return fake_run

    monkeypatch.setattr(cdn_dns.shell, "run", run_with())
    assert cdn_dns.check_public_a("cdn.example.com", "5.5.5.5") is True
    monkeypatch.setattr(cdn_dns.shell, "run", run_with(a_out="6.6.6.6\n"))
    assert cdn_dns.check_public_a("cdn.example.com", "5.5.5.5") is False
    monkeypatch.setattr(cdn_dns.shell, "run", run_with(a_out=""))
    assert cdn_dns.check_public_a("cdn.example.com", "5.5.5.5") is False
    monkeypatch.setattr(cdn_dns.shell, "run", run_with(
        a_out="5.5.5.5\n", cname_out="cl-test.gcorecdn.com.\n"))
    assert cdn_dns.check_public_a("cdn.example.com", "5.5.5.5") is False
    monkeypatch.setattr(cdn_dns.shell, "run", run_with(
        a_out="5.5.5.5\n", aaaa_out="2001:db8::1\n"))
    assert cdn_dns.check_public_a("cdn.example.com", "5.5.5.5") is False
    assert cdn_dns.check_public_a("cdn.example.com", "not-an-ip") is False


def test_rollback_to_cname_explicit_target_and_confirm():
    target = "cl-test.gcorecdn.com"
    dns = _DnsFake(rrsets=[{
        "name": "cdn.example.com", "type": "A", "ttl": 300,
        "resource_records": [{"content": ["5.5.5.5"], "enabled": True}]}])
    res = cdn_dns.rollback_to_cname(
        dns, "cdn.example.com", "cdn.example.com", target,
        managed_ip="5.5.5.5")
    assert res["target"] == target
    assert any(c[0] == "DELETE" and c[3] == "A" for c in dns.calls)
    put = [c for c in dns.calls if c[0] == "PUT"][-1]
    assert put[3] == "CNAME"
    assert put[4] == [{"content": [target], "enabled": True}]
    assert [r["type"] for r in dns.rrsets] == ["CNAME"]

    foreign = _DnsFake(rrsets=[{
        "name": "cdn.example.com", "type": "AAAA", "ttl": 300,
        "resource_records": [{"content": ["::1"]}]}])
    with pytest.raises(cdn_dns.DnsError, match="подтверждение"):
        cdn_dns.rollback_to_cname(
            foreign, "cdn.example.com", "cdn.example.com", target,
            managed_ip="5.5.5.5")
    assert not any(c[0] in ("DELETE", "PUT") for c in foreign.calls)


def test_snapshot_meta_and_restore_skips_managed_a():
    api = FakeApi()
    api.responses = [{"results": [
        {"name": "cdn.example.com", "type": "A", "ttl": 300,
         "meta": {"geo": "eu"},
         "resource_records": [{"content": ["1.2.3.4"], "enabled": True}]},
        {"name": "cdn.example.com", "type": "A", "ttl": 300,
         "resource_records": [{"content": ["5.5.5.5"], "enabled": True}]},
    ]}]
    client = cdn_dns.GcoreDnsClient(api=api)
    snap = cdn_dns.snapshot_apex(
        client, "cdn.example.com", "cdn.example.com",
        exclude_target="cl.gcorecdn.com", exclude_ip="5.5.5.5")
    assert len(snap) == 1 and snap[0]["meta"] == {"geo": "eu"}
    assert cdn_dns.filter_snapshot(
        snap + [{"name": "cdn.example.com", "type": "A",
                 "resource_records": [{"content": ["5.5.5.5"]}]}],
        "cl.gcorecdn.com", managed_ip="5.5.5.5") == snap

    dns = _DnsFake()
    snapshot = [
        snap[0],
        {"name": "cdn.example.com", "type": "A", "ttl": 300,
         "resource_records": [{"content": ["5.5.5.5"], "enabled": True}]},
        {"name": "cdn.example.com", "type": "CNAME", "ttl": 300,
         "resource_records": [{"content": ["cl.gcorecdn.com"]}]},
    ]
    cdn_dns.restore_snapshot(
        dns, "cdn.example.com", "cdn.example.com", snapshot,
        exclude_target="cl.gcorecdn.com", managed_ip="5.5.5.5")
    puts = [c for c in dns.calls if c[0] == "PUT"]
    assert len(puts) == 1
    assert puts[0][3] == "A"
    assert puts[0][4][0]["content"] == ["1.2.3.4"]
    assert puts[0][6] == {"geo": "eu"}


def test_manual_instructions_warn_flattening_edge():
    text = cdn_dns.manual_instructions("cdn.example.com",
                                       "cl.gcorecdn.com")
    assert "flattening" in text
    assert "проблемный edge" in text
    assert "connect_host" in text


def test_apply_cname_foreign_cname_requires_confirm_and_deletes():
    foreign = {
        "name": "cdn.example.com", "type": "CNAME", "ttl": 300,
        "resource_records": [{"content": ["old.example.com"],
                              "enabled": True}]}
    dns = _DnsFake(rrsets=[foreign])
    with pytest.raises(cdn_dns.DnsError, match="подтверждение"):
        cdn_dns.apply_cname(dns, "cdn.example.com", "cdn.example.com",
                            "cl-test.gcorecdn.com")
    assert not any(c[0] in ("DELETE", "PUT") for c in dns.calls)
    dns = _DnsFake(rrsets=[foreign])
    seen = []
    res = cdn_dns.apply_cname(
        dns, "cdn.example.com", "cdn.example.com", "cl-test.gcorecdn.com",
        confirm_delete=lambda rows: seen.append(rows) or True)
    assert seen and [r["type"] for r in seen[0]] == ["CNAME"]
    assert res["deleted"] == ["CNAME"]
    assert [r["type"] for r in dns.rrsets] == ["CNAME"]
    assert dns.rrsets[0]["resource_records"][0]["content"] == [
        "cl-test.gcorecdn.com"]


class _DnsFailAOnce(_DnsFake):
    def __init__(self, rrsets=None):
        super().__init__(rrsets=rrsets)
        self.failed = False

    def put_rrset(self, zone, name, rtype, resource_records, ttl=300,
                  meta=None):
        if rtype == "A" and not self.failed:
            self.failed = True
            self.calls.append(("PUT", zone, name, rtype,
                               list(resource_records), ttl, meta))
            raise RuntimeError("PUT A failed")
        return super().put_rrset(zone, name, rtype, resource_records,
                                 ttl=ttl, meta=meta)


class _DnsFailCname(_DnsFake):
    def put_rrset(self, zone, name, rtype, resource_records, ttl=300,
                  meta=None):
        if rtype == "CNAME":
            self.calls.append(("PUT", zone, name, rtype,
                               list(resource_records), ttl, meta))
            raise RuntimeError("PUT CNAME failed")
        return super().put_rrset(zone, name, rtype, resource_records,
                                 ttl=ttl, meta=meta)


def test_apply_cname_put_failure_restores_deleted_records():
    dns = _DnsFailCname(rrsets=[{
        "name": "cdn.example.com", "type": "A", "ttl": 60,
        "resource_records": [{"content": ["1.2.3.4"], "enabled": True}]}])
    with pytest.raises(RuntimeError, match="PUT CNAME failed"):
        cdn_dns.apply_cname(
            dns, "cdn.example.com", "cdn.example.com", "cl-test.gcorecdn.com",
            confirm_delete=lambda rows: True)
    types = {r["type"] for r in dns.rrsets}
    assert types == {"A"}
    a = [r for r in dns.rrsets if r["type"] == "A"][0]
    assert a["resource_records"][0]["content"] == ["1.2.3.4"]


def test_apply_a_put_failure_restores_deleted_conflicts():
    dns = _DnsFailAOnce(rrsets=[
        {"name": "cdn.example.com", "type": "A", "ttl": 60,
         "resource_records": [{"content": ["9.9.9.9"], "enabled": True}]},
        {"name": "cdn.example.com", "type": "AAAA", "ttl": 60,
         "resource_records": [{"content": ["::1"], "enabled": True}]}])
    with pytest.raises(RuntimeError, match="PUT A failed"):
        cdn_dns.apply_a(
            dns, "cdn.example.com", "cdn.example.com", "5.5.5.5",
            target="cl-test.gcorecdn.com",
            confirm_delete=lambda rows: True)
    rows = {(r["type"], tuple(r["resource_records"][0]["content"]))
            for r in dns.rrsets}
    assert rows == {("A", ("9.9.9.9",)), ("AAAA", ("::1",))}


def test_rollback_to_cname_put_failure_restores_deleted_records():
    dns = _DnsFailCname(rrsets=[
        {"name": "cdn.example.com", "type": "A", "ttl": 300,
         "resource_records": [{"content": ["5.5.5.5"], "enabled": True}]},
        {"name": "cdn.example.com", "type": "AAAA", "ttl": 300,
         "resource_records": [{"content": ["::1"], "enabled": True}]}])
    with pytest.raises(RuntimeError, match="PUT CNAME failed"):
        cdn_dns.rollback_to_cname(
            dns, "cdn.example.com", "cdn.example.com", "cl-test.gcorecdn.com",
            managed_ip="5.5.5.5", confirm_delete=lambda rows: True)
    types = {r["type"] for r in dns.rrsets}
    assert types == {"A", "AAAA"}
    a = [r for r in dns.rrsets if r["type"] == "A"][0]
    assert a["resource_records"][0]["content"] == ["5.5.5.5"]


def test_restore_snapshot_restores_foreign_cname_but_not_our_target():
    snapshot = [
        {"name": "cdn.example.com", "type": "CNAME", "ttl": 300,
         "resource_records": [{"content": ["foreign.example"],
                               "enabled": True}]},
    ]
    filtered = cdn_dns.filter_snapshot(snapshot, "cl-test.gcorecdn.com")
    assert len(filtered) == 1
    api = FakeApi()
    api.responses = [[
        {"name": "cdn.example.com", "type": "CNAME", "ttl": 300,
         "resource_records": [{"content": ["cl-test.gcorecdn.com"]}]},
    ]]
    client = cdn_dns.GcoreDnsClient(api=api)
    cdn_dns.restore_snapshot(client, "cdn.example.com",
                             "cdn.example.com", filtered)
    puts = [c for c in api.calls if c[0] == "PUT"]
    assert len(puts) == 1
    assert puts[0][2]["resource_records"][0]["content"] == ["foreign.example"]
