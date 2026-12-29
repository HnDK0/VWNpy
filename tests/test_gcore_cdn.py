"""Gcore CDN: API client, master (idempotent/resume), teardown, lock."""

import copy
import io
import json
import os
from urllib.error import HTTPError

import pytest

from vwn.core import config
from vwn.modules import cdn, gcore_cdn, sub, xray


# ── Fake HTTP response for GcoreClient.request ──────────────────────

class _Resp:
    def __init__(self, status, body=b""):
        self.status = status
        self._body = body if isinstance(body, bytes) else str(body).encode()
        self.closed = False

    def read(self):
        return self._body

    def close(self):
        self.closed = True


def _http_error(code, body=b'{"message":"err"}', headers=None):
    return HTTPError("https://api.gcore.com/x", code, "error",
                     headers or {}, io.BytesIO(body))


@pytest.fixture
def env(tmp_path, monkeypatch):
    monkeypatch.setattr(config, "XRAY_DIR", str(tmp_path))
    monkeypatch.setattr(
        gcore_cdn, "_check_ns",
        lambda domain: (True, ["ns1.gcorelabs.net", "ns2.gcdn.services"]))
    config.vwn_conf_set("SERVER_IP", "1.2.3.4")
    config.vwn_conf_set("CDN_PROVIDER", "cloudflare")
    return tmp_path


# ── API client ─────────────────────────────────────────────────────

def test_client_missing_token_and_repr(monkeypatch):
    calls = []
    monkeypatch.setattr(gcore_cdn, "urlopen",
                        lambda *a, **k: calls.append(1))
    with pytest.raises(gcore_cdn.GcoreError, match="GCORE_API_KEY"):
        gcore_cdn.GcoreClient(token="", min_interval=0).request("GET", "/x")
    assert calls == []
    rep = repr(gcore_cdn.GcoreClient(token="SECRET"))
    assert "SECRET" not in rep and "<set>" in rep


def test_client_sends_apikey_header_and_json_body(monkeypatch):
    reqs = []

    def fake_urlopen(req, timeout=None):
        reqs.append(req)
        return _Resp(200, b'{"ok": true}')

    monkeypatch.setattr(gcore_cdn, "urlopen", fake_urlopen)
    client = gcore_cdn.GcoreClient(token="SECRET", min_interval=0)
    out = client.request("POST", "/cdn/origin_groups",
                         data={"name": "x"}, params={"a": True})
    assert out == {"ok": True}
    req = reqs[0]
    headers = {k.lower(): v for k, v in req.header_items()}
    assert headers["authorization"] == "APIKey SECRET"
    assert headers["content-type"] == "application/json"
    assert req.data == b'{"name": "x"}'
    assert "a=true" in req.full_url


def test_client_401_error_does_not_leak_token(monkeypatch):
    monkeypatch.setattr(
        gcore_cdn, "urlopen",
        lambda *a, **k: (_ for _ in ()).throw(
            _http_error(401, b'{"message":"Token is invalid or expired."}')))
    client = gcore_cdn.GcoreClient(token="SECRET", min_interval=0)
    with pytest.raises(gcore_cdn.GcoreError) as excinfo:
        client.request("GET", "/cdn/clients/me")
    assert excinfo.value.status == 401
    assert "Token is invalid" in str(excinfo.value)
    assert "SECRET" not in str(excinfo.value)


def test_client_401_error_masks_echoed_token(monkeypatch):
    monkeypatch.setattr(
        gcore_cdn, "urlopen",
        lambda *a, **k: (_ for _ in ()).throw(
            _http_error(401, b'{"message":"invalid token SECRET_KEY"}')),
    )
    client = gcore_cdn.GcoreClient(token="SECRET_KEY", min_interval=0)
    with pytest.raises(gcore_cdn.GcoreError) as excinfo:
        client.request("GET", "/cdn/clients/me")
    assert "SECRET_KEY" not in str(excinfo.value)
    assert excinfo.value.body["message"] == "invalid token <hidden>"


def test_client_get_retries_429_and_5xx(monkeypatch):
    sleeps = []
    responses = [_http_error(429, headers={"Retry-After": "1"}),
                 _http_error(503), _Resp(200, b'{"ok": 1}')]

    def fake_urlopen(req, timeout=None):
        item = responses.pop(0)
        if isinstance(item, Exception):
            raise item
        return item

    monkeypatch.setattr(gcore_cdn, "urlopen", fake_urlopen)
    client = gcore_cdn.GcoreClient(token="T", min_interval=0,
                                   max_retries=2, sleep_fn=sleeps.append)
    assert client.request("GET", "/cdn/resources") == {"ok": 1}
    assert responses == []
    assert len(sleeps) == 2


def test_client_non_get_429_no_retry_with_retry_after(monkeypatch):
    calls = []
    monkeypatch.setattr(
        gcore_cdn, "urlopen",
        lambda *a, **k: calls.append(1) or (_ for _ in ()).throw(
            _http_error(429, b'{"message":"slow","retry_after":7}')))
    client = gcore_cdn.GcoreClient(token="T", min_interval=0)
    with pytest.raises(gcore_cdn.GcoreError) as excinfo:
        client.request("POST", "/cdn/resources")
    assert excinfo.value.status == 429
    assert excinfo.value.retry_after == 7
    assert len(calls) == 1


def test_client_throttle(monkeypatch):
    sleeps = []
    ticks = iter([100.0, 100.1, 100.5])
    monkeypatch.setattr(gcore_cdn.time, "monotonic", lambda: next(ticks))
    client = gcore_cdn.GcoreClient(token="T", min_interval=0.5,
                                   sleep_fn=sleeps.append)
    client._throttle()
    client._throttle()
    assert sleeps and abs(sleeps[0] - 0.4) < 1e-6


def test_client_204_and_pagination(monkeypatch):
    responses = [_Resp(204, b""),
                 _Resp(200, json.dumps({
                     "results": [{"id": 1, "name": "vwn-a"}],
                     "count": 2}).encode()),
                 _Resp(200, json.dumps({
                     "results": [{"id": 2, "name": "vwn-a"}],
                     "count": 2}).encode())]
    reqs = []

    def fake_urlopen(req, timeout=None):
        reqs.append(req)
        return responses.pop(0)

    monkeypatch.setattr(gcore_cdn, "urlopen", fake_urlopen)
    client = gcore_cdn.GcoreClient(token="T", min_interval=0)
    assert client.request("DELETE", "/cdn/resources/1") is None
    rows = client.list_origin_groups(name="vwn-a")
    assert [r["id"] for r in rows] == [1, 2]
    assert "name=vwn-a" in reqs[1].full_url
    assert "offset=1" in reqs[2].full_url


class _Stub(gcore_cdn.GcoreClient):
    def __init__(self, responses):
        super().__init__(token="T", min_interval=0)
        self._responses = list(responses)
        self.calls = []

    def request(self, method, path, data=None, params=None):
        self.calls.append((method, path, data, params))
        return self._responses.pop(0) if self._responses else None


def test_api_payload_shapes():
    stub = _Stub([{"id": 10, "name": "g"}])
    stub.create_origin_group("vwn-cdn.example.com", "1.2.3.4:443")
    _m, path, data, _p = stub.calls[-1]
    assert path == "/cdn/origin_groups"
    assert data == {
        "name": "vwn-cdn.example.com", "use_next": False,
        "sources": [{"source": "1.2.3.4:443", "enabled": True}]}

    stub = _Stub([{"id": 20}])
    stub.attach_le_cert(20, 555)
    _m, path, data, _p = stub.calls[-1]
    assert path == "/cdn/resources/20"
    assert data == {"sslData": 555, "sslEnabled": True}

    stub = _Stub([{"id": 777}])
    stub.create_custom_ssl("n", "CERT", "KEY")
    _m, path, data, _p = stub.calls[-1]
    assert path == "/cdn/sslData"
    assert data == {"name": "n", "sslCertificate": "CERT",
                    "sslPrivateKey": "KEY", "automated": False}

    stub = _Stub([{"id": 555}])
    stub.create_le_ssl("n")
    _m, path, data, _p = stub.calls[-1]
    assert data == {"name": "n", "automated": True}

    stub = _Stub([None])
    stub.prevalidate_le(20)
    assert stub.calls[-1][:2] == (
        "POST", "/cdn/resources/20/ssl/le/pre-validate")
    stub = _Stub([None])
    stub.get_ssl_status(555)
    assert stub.calls[-1][:2] == ("GET", "/cdn/sslData/555/status")
    stub = _Stub([None])
    stub.force_retry_ssl(555)
    assert stub.calls[-1][:2] == ("POST", "/cdn/sslData/555/force-retry")


def test_list_resources_filters_cname_client_side():
    stub = _Stub([{"results": [
        {"id": 1, "cname": "other.example", "deleted": False},
        {"id": 2, "cname": "cdn.example.com", "deleted": False},
        {"id": 3, "cname": "cdn.example.com", "deleted": True},
    ], "count": 3}])
    rows = stub.list_resources("cdn.example.com")
    assert [r["id"] for r in rows] == [2]
    assert stub.calls[0][3]["deleted"] == "false"
    assert stub.calls[0][3]["cname"] == "cdn.example.com"


def test_options_merge_excludes_sni_and_brotli():
    existing = {
        "sni": {"enabled": True, "sni_type": "dynamic"},
        "brotli_compression": {"enabled": False, "value": []},
        "websockets": {"enabled": False, "value": False},
        "forward_host_header": {"enabled": True, "value": True},
    }
    desired = gcore_cdn.desired_options("cdn.example.com")
    merged = gcore_cdn.merge_options(existing, desired)
    assert "sni" not in merged
    assert "brotli_compression" not in merged
    # hostHeader и forward_host_header взаимоисключающие → сбрасываем в null
    assert merged["forward_host_header"] is None
    assert merged["websockets"] == {"enabled": True, "value": True}
    assert merged["hostHeader"] == {
        "enabled": True, "value": "cdn.example.com"}
    assert merged["proxy_read_timeout"]["value"] == "120s"
    assert merged["use_dns01_le_challenge"]["value"] is True
    assert merged["gzipOn"] == {"enabled": False, "value": False}
    assert "allowedHttpMethods" in merged


# ── Fake API + DNS for orchestrator ────────────────────────────────

class FakeClient:
    def __init__(self):
        self.calls = []
        self.me = {"service": {"status": "active"},
                   "account_cname": "cl-test.gcorecdn.com"}
        self.origin_groups = {}
        self.resources = {}
        self.ssls = {}
        self._next = 100
        self.ssl_status = []
        self.prevalidate_errors = []
        self.force_retry_errors = []
        self.force_retry_count = 0
        self._le_seq = 554
        self.fail_options_once = False
        self.tamper_readback_key = None
        self.hide_ssl_resource = False

    def _id(self):
        self._next += 1
        return self._next

    def clients_me(self):
        self.calls.append(("clients_me",))
        return copy.deepcopy(self.me)

    def list_origin_groups(self, name=None):
        self.calls.append(("list_origin_groups", name))
        rows = list(self.origin_groups.values())
        if name:
            rows = [g for g in rows if g.get("name") == name]
        return [copy.deepcopy(g) for g in rows]

    def get_origin_group(self, gid):
        self.calls.append(("get_origin_group", gid))
        if gid not in self.origin_groups:
            raise gcore_cdn.GcoreError("not found", status=404)
        g = copy.deepcopy(self.origin_groups[gid])
        g["has_related_resources"] = any(
            gid == self._resource_group_id(r) for r in self.resources.values())
        return g

    @staticmethod
    def _resource_group_id(res):
        og = res.get("originGroup")
        if isinstance(og, dict):
            return og.get("id")
        return og

    def create_origin_group(self, name, source):
        self.calls.append(("create_origin_group", name, source))
        gid = self._id()
        self.origin_groups[gid] = {
            "id": gid, "name": name,
            "sources": [{"source": source, "enabled": True}],
            "has_related_resources": False,
        }
        return copy.deepcopy(self.origin_groups[gid])

    def update_origin_group(self, gid, sources):
        self.calls.append(("update_origin_group", gid, sources))
        self.origin_groups[gid]["sources"] = copy.deepcopy(sources)
        return copy.deepcopy(self.origin_groups[gid])

    def delete_origin_group(self, gid):
        self.calls.append(("delete_origin_group", gid))
        self.origin_groups.pop(gid, None)

    def list_resources(self, cname=None):
        self.calls.append(("list_resources", cname))
        rows = []
        for r in self.resources.values():
            if cname and r.get("cname", "").lower() != cname.lower():
                continue
            rows.append(copy.deepcopy(r))
        return rows

    def get_resource(self, rid):
        self.calls.append(("get_resource", rid))
        if rid not in self.resources:
            raise gcore_cdn.GcoreError("not found", status=404)
        res = copy.deepcopy(self.resources[rid])
        if self.hide_ssl_resource and res.get("sslEnabled"):
            res["sslEnabled"] = False
            res.pop("sslData", None)
        if self.tamper_readback_key and isinstance(res.get("options"), dict):
            res["options"].pop(self.tamper_readback_key, None)
        return res

    def create_resource(self, payload):
        self.calls.append(("create_resource", copy.deepcopy(payload)))
        rid = self._id()
        res = copy.deepcopy(payload)
        res.update({"id": rid, "status": "processed", "sslEnabled": False,
                    "options": copy.deepcopy(payload.get("options") or {})})
        self.resources[rid] = res
        return copy.deepcopy(res)

    def patch_resource(self, rid, payload):
        self.calls.append(("patch_resource", rid, copy.deepcopy(payload)))
        if self.fail_options_once and "options" in payload:
            self.fail_options_once = False
            raise gcore_cdn.GcoreError("bad options", status=400)
        if rid not in self.resources:
            raise gcore_cdn.GcoreError("not found", status=404)
        res = self.resources[rid]
        for k, v in payload.items():
            if k == "options":
                res.setdefault("options", {}).update(copy.deepcopy(v))
            else:
                res[k] = copy.deepcopy(v)
        return copy.deepcopy(res)

    def delete_resource(self, rid):
        self.calls.append(("delete_resource", rid))
        self.resources.pop(rid, None)

    def create_le_ssl(self, name):
        self.calls.append(("create_le_ssl", name))
        self._le_seq += 1
        sid = self._le_seq
        self.ssls[sid] = {"id": sid, "name": name, "automated": True}
        return {"id": sid}

    def prevalidate_le(self, rid):
        self.calls.append(("prevalidate_le", rid))
        if self.prevalidate_errors:
            raise self.prevalidate_errors.pop(0)
        return {}

    def attach_le_cert(self, rid, cert_id):
        self.calls.append(("attach_le_cert", rid, cert_id))
        return self.patch_resource(rid, {"sslData": cert_id,
                                         "sslEnabled": True})

    def get_ssl_status(self, cert_id):
        self.calls.append(("get_ssl_status", cert_id))
        if not self.ssl_status:
            return {"active": True, "latest_status": {"status": "DONE"}}
        item = self.ssl_status.pop(0)
        if isinstance(item, Exception):
            raise item
        return item

    def force_retry_ssl(self, cert_id):
        self.calls.append(("force_retry_ssl", cert_id))
        if self.force_retry_errors:
            raise self.force_retry_errors.pop(0)
        self.force_retry_count += 1
        return {}

    def create_custom_ssl(self, name, cert, key):
        self.calls.append(("create_custom_ssl", name, cert, key))
        sid = 777
        self.ssls[sid] = {"id": sid, "name": name, "automated": False}
        return {"id": sid}

    def get_ssl_data(self, cert_id):
        return copy.deepcopy(self.ssls.get(cert_id, {}))

    def delete_ssl(self, cert_id):
        self.ssls.pop(cert_id, None)


class FakeDnsClient:
    def __init__(self, rrsets=None, zone="cdn.example.com"):
        self.zone = zone
        self.rrsets = list(rrsets or [])
        self.calls = []

    def find_zone(self, domain):
        self.calls.append(("find_zone", domain))
        return self.zone

    def get_rrsets(self, zone):
        self.calls.append(("get_rrsets", zone))
        return copy.deepcopy(self.rrsets)

    def put_rrset(self, zone, name, rtype, resource_records, ttl=300,
                  meta=None):
        self.calls.append(("put_rrset", zone, name, rtype,
                           copy.deepcopy(resource_records), ttl))
        self.rrsets = [r for r in self.rrsets
                       if not (r.get("name") == name
                               and str(r.get("type")).upper() == rtype.upper())]
        item = {"name": name, "type": rtype, "ttl": ttl,
                "resource_records": copy.deepcopy(resource_records)}
        if meta is not None:
            item["meta"] = copy.deepcopy(meta)
        self.rrsets.append(item)
        return {}

    def delete_rrset(self, zone, name, rtype):
        self.calls.append(("delete_rrset", zone, name, rtype))
        self.rrsets = [r for r in self.rrsets
                       if not (r.get("name") == name
                               and str(r.get("type")).upper() == rtype.upper())]


def _setup_kwargs(client, dns, **over):
    kw = dict(client=client, dns_client=dns, activate=False,
              confirm=lambda p: True, check_dns=lambda d, t: True,
              sleep_fn=lambda s: None, poll_interval=0, max_polls=5,
              verify_dns=True)
    kw.update(over)
    return kw


def test_setup_success_le_dns01(env):
    client = FakeClient()
    dns = FakeDnsClient()
    res = gcore_cdn.setup("cdn.example.com", **_setup_kwargs(client, dns))
    assert res["paused"] is False and res["stage"] == "active"
    assert config.vwn_conf_get("GCORE_DOMAIN") == "cdn.example.com"
    state = gcore_cdn.load_state()
    assert state["domain"] == "cdn.example.com"
    assert state["ssl"]["mode"] == "le"
    assert state["ssl"]["status"] == "active"
    assert state["dns"]["status"] == "applied"
    assert state["dns"]["zone"] == "cdn.example.com"
    assert state["resource_id"] in client.resources
    rid = state["resource_id"]
    res_obj = client.resources[rid]
    assert res_obj["cname"] == "cdn.example.com"
    assert res_obj["originProtocol"] == "HTTPS"
    assert res_obj["proxy_ssl_enabled"] is False
    assert res_obj["sslEnabled"] is True
    assert res_obj["originGroup"] == state["origin_group_id"]
    group = client.origin_groups[state["origin_group_id"]]
    assert group["sources"] == [{"source": "1.2.3.4:443", "enabled": True}]
    # options: desired keys present, sni/brotli не передавались
    opt_patches = [c[2]["options"] for c in client.calls
                   if c[0] == "patch_resource" and "options" in c[2]]
    assert opt_patches
    opts = opt_patches[-1]
    assert "sni" not in opts and "brotli_compression" not in opts
    assert opts.get("forward_host_header") is None
    assert opts["gzipOn"] == {"enabled": False, "value": False}
    assert opts["websockets"] == {"enabled": True, "value": True}
    assert opts["hostHeader"] == {"enabled": True, "value": "cdn.example.com"}
    assert opts["use_dns01_le_challenge"]["value"] is True
    assert opts["proxy_read_timeout"]["value"] == "120s"
    assert res_obj["options"]["redirect_http_to_https"] == {
        "enabled": True, "value": True}
    # DNS CNAME
    puts = [c for c in dns.calls if c[0] == "put_rrset"]
    assert puts and puts[0][3] == "CNAME"
    assert puts[0][4] == [{"content": ["cl-test.gcorecdn.com"],
                           "enabled": True}]
    # State file 0600
    if os.name == "posix":
        assert os.stat(gcore_cdn.state_path()).st_mode & 0o777 == 0o600


def test_setup_existing_resource_reused_with_diff_confirm(env):
    client = FakeClient()
    group = client.create_origin_group("vwn-cdn.example.com", "1.2.3.4")
    gid = group["id"]
    client.resources[20] = {
        "id": 20, "cname": "cdn.example.com", "originProtocol": "HTTP",
        "originGroup": {"id": gid}, "active": True,
        "proxy_ssl_enabled": True, "sslEnabled": False,
        "options": {"hostHeader": {"enabled": True, "value": "1.2.3.4"}},
    }
    client.calls.clear()
    dns = FakeDnsClient()
    seen_confirm = []

    def confirm(payload):
        seen_confirm.append(payload["type"])
        return True

    res = gcore_cdn.setup(
        "cdn.example.com",
        **_setup_kwargs(client, dns, confirm=confirm))
    assert res["paused"] is False
    state = gcore_cdn.load_state()
    assert state["resource_id"] == 20
    assert state["origin_group_id"] == gid
    # не создавались дубли
    assert not any(c[0] == "create_origin_group" for c in client.calls)
    assert not any(c[0] == "create_resource" for c in client.calls)
    updates = [c for c in client.calls if c[0] == "update_origin_group"]
    assert updates and updates[0][2] == [
        {"source": "1.2.3.4:443", "enabled": True}]
    # diff подтверждения
    assert "resource_top" in seen_confirm
    assert "options" in seen_confirm
    res_obj = client.resources[20]
    assert res_obj["originProtocol"] == "HTTPS"
    assert res_obj["proxy_ssl_enabled"] is False
    assert res_obj["options"]["hostHeader"]["value"] == "cdn.example.com"


def test_setup_activation_preserves_prev_connect_host(env, monkeypatch):
    client = FakeClient()
    dns = FakeDnsClient()
    events = []

    def fake_set_provider(prov):
        events.append(("provider", prov))
        st = gcore_cdn.load_state()
        st["prev_connect_host"] = "9.9.9.9"
        gcore_cdn.save_state(st)
        config.vwn_conf_set("CDN_PROVIDER", prov)

    monkeypatch.setattr(cdn, "gcore_ips", lambda refresh=False: ["5.5.5.5"])
    monkeypatch.setattr(cdn, "scan", lambda *a, **k: 0)
    monkeypatch.setattr(cdn, "find_best_for_domain",
                        lambda *a, **k: "5.5.5.5")
    monkeypatch.setattr(cdn, "set_provider", fake_set_provider)
    monkeypatch.setattr(cdn, "apply_ip", lambda ip: True)
    monkeypatch.setattr(cdn, "set_mode", lambda mode: None)
    res = gcore_cdn.setup("cdn.example.com",
                          **_setup_kwargs(client, dns, activate=True))
    assert res["paused"] is False and res["stage"] == "active"
    st = gcore_cdn.load_state()
    assert st["active"] is True
    assert st["edge_ip"] == "5.5.5.5"
    assert st["prev_connect_host"] == "9.9.9.9"
    assert ("provider", "gcore") in events


def test_setup_existing_foreign_source_requires_confirm(env):
    client = FakeClient()
    group = client.create_origin_group("vwn-cdn.example.com", "9.9.9.9:443")
    client.calls.clear()
    dns = FakeDnsClient()
    seen = []

    def confirm(payload):
        seen.append(payload)
        return False

    with pytest.raises(gcore_cdn.GcoreError, match="отклонено"):
        gcore_cdn.setup("cdn.example.com",
                        **_setup_kwargs(client, dns, confirm=confirm))
    assert any(p["type"] == "origin_sources" for p in seen)
    assert not any(c[0] == "update_origin_group" for c in client.calls)
    assert client.origin_groups[group["id"]]["sources"][0]["source"] == \
        "9.9.9.9:443"


def test_setup_service_status_new_raises(env):
    client = FakeClient()
    client.me["service"]["status"] = "new"
    dns = FakeDnsClient()
    with pytest.raises(gcore_cdn.GcoreError, match="не активна"):
        gcore_cdn.setup("cdn.example.com", **_setup_kwargs(client, dns))


def test_setup_manual_dns_pause_and_resume(env):
    client = FakeClient()
    dns = FakeDnsClient()
    checks = []

    def check(d, t):
        checks.append((d, t))
        return True

    kw = _setup_kwargs(client, dns, dns_mode="manual", check_dns=check)
    first = gcore_cdn.setup("cdn.example.com", **kw)
    assert first["paused"] is True and first["stage"] == "dns_manual"
    assert not any(c[0] == "create_le_ssl" for c in client.calls)
    st = gcore_cdn.load_state()
    assert st["dns"]["mode"] == "manual" and st["dns"]["status"] == "pending"
    second = gcore_cdn.resume("cdn.example.com", **kw)
    assert second["paused"] is False and second["stage"] == "active"
    assert checks and checks[0][0] == "cdn.example.com"
    assert any(c[0] == "create_le_ssl" for c in client.calls)


def test_le_polling_400_null_pending_then_done_and_429_retry(env):
    client = FakeClient()
    client.ssl_status = [
        gcore_cdn.GcoreError("bad", status=400),
        {"active": True, "latest_status": None},
        gcore_cdn.GcoreError("slow", status=429, retry_after=3),
        {"latest_status": {"status": "DONE"}},
    ]
    sleeps = []
    dns = FakeDnsClient()
    res = gcore_cdn.setup(
        "cdn.example.com",
        **_setup_kwargs(client, dns, sleep_fn=sleeps.append,
                        poll_interval=1, max_polls=8))
    assert res["paused"] is False
    assert 3 in sleeps
    assert gcore_cdn.load_state()["ssl"]["status"] == "active"


def test_le_failed_bounded_force_retry(env):
    client = FakeClient()
    client.ssl_status = [
        {"latest_status": {"status": "FAILED", "error": "dns", "id": 1}},
        {"latest_status": {"status": "FAILED", "error": "dns", "id": 2}},
        {"latest_status": {"status": "FAILED", "error": "dns", "id": 3}},
    ]
    dns = FakeDnsClient()
    with pytest.raises(gcore_cdn.GcoreError, match="FAILED"):
        gcore_cdn.setup(
            "cdn.example.com",
            **_setup_kwargs(client, dns, poll_interval=0, max_polls=10,
                            max_force_retries=2))
    assert client.force_retry_count == 2
    assert gcore_cdn.load_state()["ssl"]["status"] == "failed"


def test_le_failed_then_force_retry_succeeds(env):
    client = FakeClient()
    client.ssl_status = [
        {"latest_status": {"status": "FAILED", "error": "dns"}},
        {"latest_status": {"status": "DONE"}},
    ]
    dns = FakeDnsClient()
    res = gcore_cdn.setup(
        "cdn.example.com",
        **_setup_kwargs(client, dns, poll_interval=0, max_polls=5))
    assert res["paused"] is False
    assert client.force_retry_count == 1


def test_prevalidate_400_continues_issuance(env):
    client = FakeClient()
    client.prevalidate_errors = [
        gcore_cdn.GcoreError("pre-validate failed", status=400)]
    dns = FakeDnsClient()
    msgs = []
    res = gcore_cdn.setup(
        "cdn.example.com",
        **_setup_kwargs(client, dns, progress=msgs.append))
    assert res["paused"] is False
    assert any("pre-validate" in m and "продолжаем" in m for m in msgs)
    assert any(c[0] == "attach_le_cert" for c in client.calls)


def test_prevalidate_429_exhausted_continues_issuance(env):
    client = FakeClient()
    client.prevalidate_errors = [
        gcore_cdn.GcoreError("slow", status=429, retry_after=0)
        for _ in range(5)]
    dns = FakeDnsClient()
    res = gcore_cdn.setup(
        "cdn.example.com",
        **_setup_kwargs(client, dns, poll_interval=0,
                        sleep_fn=lambda s: None))
    assert res["paused"] is False
    assert len([c for c in client.calls
                if c[0] == "prevalidate_le"]) == 5
    assert any(c[0] == "attach_le_cert" for c in client.calls)


def test_prevalidate_429_retry_after(env):
    client = FakeClient()
    client.prevalidate_errors = [
        gcore_cdn.GcoreError("slow", status=429, retry_after=2)]
    sleeps = []
    dns = FakeDnsClient()
    res = gcore_cdn.setup(
        "cdn.example.com",
        **_setup_kwargs(client, dns, sleep_fn=sleeps.append,
                        poll_interval=0))
    assert res["paused"] is False
    assert 2 in sleeps
    assert len([c for c in client.calls if c[0] == "prevalidate_le"]) == 2


def test_fallback_custom_cert(env):
    client = FakeClient()
    client.ssl_status = [
        {"latest_status": {"status": "FAILED", "error": "x"}},
        {"latest_status": {"status": "FAILED", "error": "x"}},
    ]
    dns = FakeDnsClient()
    res = gcore_cdn.setup(
        "cdn.example.com",
        **_setup_kwargs(client, dns, max_force_retries=0,
                        custom_cert={"cert": "CERTPEM", "key": "KEYPEM"}))
    assert res["paused"] is False
    st = gcore_cdn.load_state()
    assert st["ssl"]["mode"] == "custom"
    assert st["ssl"]["status"] == "active"
    assert "le_id" not in st["ssl"]
    assert "prevalidated" not in st["ssl"]
    custom = [c for c in client.calls if c[0] == "create_custom_ssl"]
    assert custom and custom[0][2:] == ("CERTPEM", "KEYPEM")
    res_obj = client.resources[st["resource_id"]]
    assert res_obj["sslEnabled"] is True
    assert str(res_obj["sslData"]) == str(st["ssl"]["custom_id"])
    calls_before = len(client.calls)
    # повторный setup/resume не перехватывает failed LE и не трогает sslData
    res2 = gcore_cdn.setup(
        "cdn.example.com",
        **_setup_kwargs(client, dns, max_force_retries=0))
    assert res2["paused"] is False
    new_calls = client.calls[calls_before:]
    assert not any(c[0] in ("create_le_ssl", "prevalidate_le",
                            "attach_le_cert", "force_retry_ssl",
                            "create_custom_ssl") for c in new_calls)
    assert str(client.resources[st["resource_id"]]["sslData"]) == \
        str(st["ssl"]["custom_id"])


def test_resume_ssl_pending_preserves_dns_snapshot(env):
    client = FakeClient()
    dns = FakeDnsClient(rrsets=[{
        "name": "cdn.example.com", "type": "A", "ttl": 60,
        "resource_records": [{"content": ["1.2.3.4"], "enabled": True}]}])
    client.ssl_status = [{"active": True, "latest_status": None}]
    first = gcore_cdn.setup(
        "cdn.example.com",
        **_setup_kwargs(client, dns, max_polls=1, poll_interval=0))
    assert first["paused"] is True and first["stage"] == "ssl_pending"
    snap = gcore_cdn.load_state()["dns"]["previous_records"]
    assert snap and snap[0]["type"] == "A"
    # повторный запуск: снапшот не перезаписывается CNAME-записью
    client.ssl_status = [{"latest_status": {"status": "DONE"}}]
    second = gcore_cdn.setup(
        "cdn.example.com",
        **_setup_kwargs(client, dns, max_polls=3, poll_interval=0))
    assert second["paused"] is False
    assert gcore_cdn.load_state()["dns"]["previous_records"] == snap
    assert len([c for c in client.calls if c[0] == "create_resource"]) == 1


def test_activation_rolls_back_provider_on_apply_failure(env, monkeypatch):
    client = FakeClient()
    dns = FakeDnsClient()
    cur = {"provider": "cloudflare"}

    def fake_set_provider(prov):
        cur["provider"] = prov

    monkeypatch.setattr(cdn, "provider", lambda: cur["provider"])
    monkeypatch.setattr(cdn, "gcore_ips", lambda refresh=False: ["5.5.5.5"])
    monkeypatch.setattr(cdn, "scan", lambda *a, **k: 0)
    monkeypatch.setattr(cdn, "find_best_for_domain",
                        lambda *a, **k: "5.5.5.5")
    monkeypatch.setattr(cdn, "set_provider", fake_set_provider)
    monkeypatch.setattr(cdn, "apply_ip",
                        lambda ip: (_ for _ in ()).throw(
                            RuntimeError("apply failed")))
    with pytest.raises(RuntimeError, match="apply failed"):
        gcore_cdn.setup("cdn.example.com",
                        **_setup_kwargs(client, dns, activate=True))
    assert cur["provider"] == "cloudflare"
    assert gcore_cdn.load_state()["stage"] == "activate"


def test_activation_rollback_restores_cf_connect_host(env, monkeypatch):
    client = FakeClient()
    dns = FakeDnsClient()
    monkeypatch.setattr(cdn, "XRAY_DIR", str(env))
    (env / "connect_host").write_text("1.1.1.1\n", encoding="utf-8")
    config.vwn_conf_set("CDN_PROVIDER", "cloudflare")
    monkeypatch.setattr(xray, "_re_render_nginx_checked", lambda *a, **k: None)
    monkeypatch.setattr(cdn.shell, "run", lambda *a, **k: None)
    monkeypatch.setattr(sub, "rebuild_all_sub_files", lambda *a, **k: 0)
    monkeypatch.setattr(cdn, "gcore_ips", lambda refresh=False: ["5.5.5.5"])
    monkeypatch.setattr(cdn, "scan", lambda *a, **k: 0)
    monkeypatch.setattr(cdn, "find_best_for_domain",
                        lambda *a, **k: "5.5.5.5")
    real_apply = cdn.apply_ip

    def flaky_apply(ip):
        if ip == "5.5.5.5":
            raise RuntimeError("apply failed")
        return real_apply(ip)

    monkeypatch.setattr(cdn, "apply_ip", flaky_apply)
    with pytest.raises(RuntimeError, match="apply failed"):
        gcore_cdn.setup("cdn.example.com",
                        **_setup_kwargs(client, dns, activate=True))
    assert config.vwn_conf_get("CDN_PROVIDER") == "cloudflare"
    assert (env / "connect_host").read_text().strip() == "1.1.1.1"
    assert gcore_cdn.load_state()["prev_connect_host"] == "1.1.1.1"


def test_activation_rejects_invalid_ip_before_provider_switch(env, monkeypatch):
    client = FakeClient()
    dns = FakeDnsClient()
    switched = []
    monkeypatch.setattr(cdn, "provider", lambda: "cloudflare")
    monkeypatch.setattr(cdn, "gcore_ips", lambda refresh=False: ["5.5.5.5"])
    monkeypatch.setattr(cdn, "scan", lambda *a, **k: 0)
    monkeypatch.setattr(cdn, "find_best_for_domain",
                        lambda *a, **k: "not-an-ip")
    monkeypatch.setattr(cdn, "set_provider",
                        lambda p: switched.append(p))
    with pytest.raises(gcore_cdn.GcoreError, match="Некорректный"):
        gcore_cdn.setup("cdn.example.com",
                        **_setup_kwargs(client, dns, activate=True))
    assert switched == []


def test_activation_orders_ip_before_provider(env, monkeypatch):
    client = FakeClient()
    dns = FakeDnsClient()
    events = []
    monkeypatch.setattr(cdn, "gcore_ips", lambda refresh=False: events.append(
        ("ips", refresh)) or ["5.5.5.5"])
    monkeypatch.setattr(cdn, "scan", lambda *a, **k: events.append(
        ("scan", k)) or 0)
    monkeypatch.setattr(cdn, "find_best_for_domain",
                        lambda *a, **k: events.append(("best", a)) or "5.5.5.5")
    monkeypatch.setattr(cdn, "set_provider",
                        lambda p: events.append(("provider", p)))
    monkeypatch.setattr(cdn, "set_mode",
                        lambda m: events.append(("mode", m)))
    monkeypatch.setattr(cdn, "apply_ip",
                        lambda ip: events.append(("apply", ip)) or True)
    res = gcore_cdn.setup(
        "cdn.example.com",
        **_setup_kwargs(client, dns, activate=True))
    assert res["paused"] is False
    assert res["edge_ip"] == "5.5.5.5"
    names = [e[0] for e in events]
    assert names.index("best") < names.index("provider")
    assert names.index("provider") < names.index("apply")
    assert ("mode", "auto_scan") in events
    assert ("provider", "gcore") in events
    assert gcore_cdn.load_state()["active"] is True


def test_state_domain_match_is_case_insensitive(env):
    gcore_cdn.save_state({"domain": "CDN.Example.com"})
    client = FakeClient()
    dns = FakeDnsClient()
    res = gcore_cdn.setup("cdn.example.com",
                          **_setup_kwargs(client, dns))
    assert res["paused"] is False
    assert config.vwn_conf_get("GCORE_DOMAIN") == "cdn.example.com"


def test_state_domain_mismatch_raises(env):
    gcore_cdn.save_state({"domain": "other.example"})
    config.vwn_conf_set("GCORE_DOMAIN", "keep.example.com")
    client = FakeClient()
    with pytest.raises(gcore_cdn.GcoreError, match="другому домену"):
        gcore_cdn.setup("cdn.example.com",
                        **_setup_kwargs(client, FakeDnsClient()))
    assert config.vwn_conf_get("GCORE_DOMAIN") == "keep.example.com"


def test_lock_prevents_parallel_setup(env):
    client = FakeClient()
    dns = FakeDnsClient()
    assert cdn._try_lock(gcore_cdn.lock_path()) is True
    try:
        with pytest.raises(gcore_cdn.GcoreError, match="уже запущен"):
            gcore_cdn.setup("cdn.example.com",
                            **_setup_kwargs(client, dns))
    finally:
        cdn._release_lock(gcore_cdn.lock_path())


def test_teardown_restores_dns_snapshot_without_mode(env):
    client = FakeClient()
    dns = FakeDnsClient(rrsets=[])
    gcore_cdn.save_state({
        "domain": "cdn.example.com",
        "dns": {
            "zone": "cdn.example.com",
            "status": "pending",
            "previous_records": [{
                "name": "cdn.example.com", "type": "A", "ttl": 60,
                "resource_records": [{"content": ["1.2.3.4"],
                                      "enabled": True}]}],
        },
    })
    config.vwn_conf_set("CDN_PROVIDER", "cloudflare")
    res = gcore_cdn.teardown("cdn.example.com", client=client,
                             dns_client=dns, confirm=lambda p: True)
    assert res["dns_restored"] is True
    puts = [c for c in dns.calls if c[0] == "put_rrset"]
    assert any(c[3] == "A" for c in puts)


def test_teardown_domain_match_is_case_insensitive(env):
    gcore_cdn.save_state({"domain": "CDN.Example.com"})
    config.vwn_conf_set("CDN_PROVIDER", "cloudflare")
    client = FakeClient()
    dns = FakeDnsClient()
    res = gcore_cdn.teardown("cdn.example.com", client=client,
                             dns_client=dns, confirm=lambda p: True)
    assert res["domain"] == "cdn.example.com"
    assert not gcore_cdn.load_state()


def test_teardown_rejects_other_domain(env):
    gcore_cdn.save_state({"domain": "cdn.example.com",
                          "dns": {"mode": "manual"}})
    client = FakeClient()
    dns = FakeDnsClient()
    with pytest.raises(gcore_cdn.GcoreError, match="другому домену"):
        gcore_cdn.teardown("other.example", client=client,
                           dns_client=dns, confirm=lambda p: True)
    assert client.calls == []
    assert gcore_cdn.load_state()["domain"] == "cdn.example.com"


def test_teardown_keeps_state_if_provider_switch_fails(env, monkeypatch):
    gcore_cdn.save_state({"domain": "cdn.example.com"})
    config.vwn_conf_set("CDN_PROVIDER", "gcore")
    monkeypatch.setattr(cdn, "set_provider",
                        lambda p: (_ for _ in ()).throw(RuntimeError("boom")))
    with pytest.raises(RuntimeError, match="boom"):
        gcore_cdn.teardown("cdn.example.com", client=FakeClient(),
                           dns_client=FakeDnsClient(),
                           confirm=lambda p: True)
    assert gcore_cdn.load_state()["domain"] == "cdn.example.com"


def test_teardown_restores_dns_deactivates_deletes(env, monkeypatch):
    client = FakeClient()
    group = client.create_origin_group("vwn-cdn.example.com", "1.2.3.4:443")
    gid = group["id"]
    client.resources[20] = {
        "id": 20, "cname": "cdn.example.com", "active": True,
        "originGroup": {"id": gid}, "sslEnabled": True, "sslData": 555,
        "options": {},
    }
    dns = FakeDnsClient(rrsets=[{
        "name": "cdn.example.com", "type": "CNAME", "ttl": 300,
        "resource_records": [{"content": ["cl-test.gcorecdn.com"]}]}])
    gcore_cdn.save_state({
        "domain": "cdn.example.com", "origin_group_id": gid,
        "resource_id": 20,
        "ssl": {"mode": "le", "le_id": 555, "status": "active"},
        "dns": {"mode": "gcore", "zone": "cdn.example.com",
                "previous_records": [{
                    "name": "cdn.example.com", "type": "A", "ttl": 60,
                    "resource_records": [{"content": ["1.2.3.4"],
                                          "enabled": True}]}],
                "status": "applied"},
    })
    config.vwn_conf_set("CDN_PROVIDER", "gcore")
    provider_calls = []
    monkeypatch.setattr(cdn, "set_provider",
                        lambda p: provider_calls.append(p))
    res = gcore_cdn.teardown("cdn.example.com", client=client,
                             dns_client=dns, confirm=lambda p: True)
    assert res["dns_restored"] is True
    assert res["resource_deleted"] is True
    assert res["origin_group_deleted"] is True
    assert not gcore_cdn.load_state()
    assert provider_calls == ["cloudflare"]
    # DNS восстановлен: CNAME удалён, A возвращён
    assert any(c[0] == "delete_rrset" and c[3] == "CNAME" for c in dns.calls)
    assert any(c[0] == "put_rrset" and c[3] == "A" for c in dns.calls)
    patch_idx = [i for i, c in enumerate(client.calls)
                 if c[0] == "patch_resource" and c[2] == {"active": False}]
    delete_idx = [i for i, c in enumerate(client.calls)
                  if c[0] == "delete_resource"]
    assert patch_idx and delete_idx and patch_idx[0] < delete_idx[0]


def test_teardown_keeps_origin_group_with_related_resources(env, monkeypatch):
    client = FakeClient()
    group = client.create_origin_group("vwn-cdn.example.com", "1.2.3.4:443")
    gid = group["id"]
    client.resources[20] = {"id": 20, "cname": "cdn.example.com",
                            "originGroup": {"id": gid}, "active": True,
                            "options": {}}
    client.resources[21] = {"id": 21, "cname": "other.example",
                            "originGroup": {"id": gid}, "active": True,
                            "options": {}}
    gcore_cdn.save_state({
        "domain": "cdn.example.com", "origin_group_id": gid,
        "resource_id": 20, "dns": {"mode": "manual", "status": "applied"},
    })
    config.vwn_conf_set("CDN_PROVIDER", "gcore")
    seen = []
    monkeypatch.setattr(cdn, "set_provider", lambda p: None)
    res = gcore_cdn.teardown(
        "cdn.example.com", client=client, confirm=lambda p: seen.append(p)
        or True)
    assert res["origin_group_deleted"] is False
    assert res.get("origin_group_kept") is True
    assert any(p["type"] == "dns_manual_delete" for p in seen)
    assert gid in client.origin_groups


def test_status_reports_state(env):
    gcore_cdn.save_state({
        "domain": "cdn.example.com", "stage": "ssl_pending",
        "resource_id": 20, "origin_group_id": 10,
        "ssl": {"mode": "le", "status": "pending", "le_id": 555},
        "dns": {"mode": "gcore", "status": "applied"},
    })
    st = gcore_cdn.status()
    assert st["provider"] == "cloudflare"
    assert st["domain"] == "cdn.example.com"
    assert st["stage"] == "ssl_pending"
    assert st["resource_id"] == 20
    assert st["ssl"]["le_id"] == 555


def test_retry_certificate_creates_new_cert(env):
    client = FakeClient()
    dns = FakeDnsClient()
    client.ssl_status = [{"latest_status": {"status": "FAILED", "id": 1}}]
    with pytest.raises(gcore_cdn.GcoreError):
        gcore_cdn.setup("cdn.example.com",
                        **_setup_kwargs(client, dns, max_force_retries=0))
    old = gcore_cdn.load_state()["ssl"]
    assert old["status"] == "failed" and old["le_id"] == 555
    client.ssl_status = [{"latest_status": {"status": "DONE"}}]
    res = gcore_cdn.retry_certificate(
        "cdn.example.com", **_setup_kwargs(client, dns))
    assert res["paused"] is False
    st = gcore_cdn.load_state()["ssl"]
    assert st["status"] == "active"
    assert st["le_id"] != old["le_id"]
    creates = [c for c in client.calls if c[0] == "create_le_ssl"]
    assert len(creates) == 2
    rid = gcore_cdn.load_state()["resource_id"]
    assert str(client.resources[rid]["sslData"]) == str(st["le_id"])


def test_options_400_falls_back_to_critical_30s(env):
    client = FakeClient()
    client.fail_options_once = True
    dns = FakeDnsClient()
    res = gcore_cdn.setup("cdn.example.com", **_setup_kwargs(client, dns))
    assert res["paused"] is False
    option_patches = [c[2]["options"] for c in client.calls
                      if c[0] == "patch_resource" and "options" in c[2]]
    assert len(option_patches) >= 2
    fallback = option_patches[-1]
    assert fallback["proxy_read_timeout"] == {
        "enabled": True, "value": "30s"}
    assert fallback["use_dns01_le_challenge"] == {
        "enabled": True, "value": True}
    assert "websockets" in fallback and "hostHeader" in fallback
    assert "allowedHttpMethods" in fallback
    assert "edge_cache_settings" in fallback


def test_options_readback_mismatch_raises(env):
    client = FakeClient()
    client.tamper_readback_key = "proxy_read_timeout"
    dns = FakeDnsClient()
    with pytest.raises(gcore_cdn.GcoreError, match="read-back"):
        gcore_cdn.setup("cdn.example.com", **_setup_kwargs(client, dns))


def test_options_dynamic_sni_patched_without_brotli_and_sni_readback(env):
    client = FakeClient()
    group = client.create_origin_group("vwn-cdn.example.com",
                                       "1.2.3.4:443")
    gid = group["id"]
    client.resources[20] = {
        "id": 20, "cname": "cdn.example.com",
        "originProtocol": "HTTPS", "originGroup": {"id": gid},
        "active": True, "proxy_ssl_enabled": False,
        "sslEnabled": False,
        "options": {
            "sni": {"enabled": True, "sni_type": "static",
                    "custom_hostname": "old.example"},
            "brotli_compression": {"enabled": False, "value": []},
        },
    }
    client.calls.clear()
    dns = FakeDnsClient()
    res = gcore_cdn.setup("cdn.example.com", **_setup_kwargs(client, dns))
    assert res["paused"] is False
    patches = [c[2]["options"] for c in client.calls
               if c[0] == "patch_resource" and "options" in c[2]]
    sni_patches = [p for p in patches
                   if isinstance(p.get("sni"), dict)
                   and p["sni"].get("sni_type") == "dynamic"]
    assert sni_patches
    assert "brotli_compression" not in sni_patches[-1]
    assert sni_patches[-1]["sni"]["custom_hostname"] == ""
    assert client.resources[20]["options"]["sni"]["sni_type"] == "dynamic"


def test_origin_group_create_without_id_raises(env):
    client = FakeClient()

    def bad_create(name, source):
        client.calls.append(("create_origin_group", name, source))
        return {}

    client.create_origin_group = bad_create
    dns = FakeDnsClient()
    with pytest.raises(gcore_cdn.GcoreError, match="origin group"):
        gcore_cdn.setup("cdn.example.com", **_setup_kwargs(client, dns))
    assert not any(c[0] == "create_resource" for c in client.calls)


def test_le_reuses_existing_valid_le_on_resource(env):
    import datetime
    client = FakeClient()
    group = client.create_origin_group("vwn-cdn.example.com",
                                       "1.2.3.4:443")
    gid = group["id"]
    future = (datetime.datetime.now(datetime.timezone.utc)
              + datetime.timedelta(days=60)).isoformat().replace("+00:00", "Z")
    client.ssls[900] = {
        "id": 900, "automated": True,
        "cert_subject_cn": "other.example.com",
        "cert_subject_alt": "DNS:other.example.com,DNS:cdn.example.com",
        "validity_not_after": future,
    }
    client.resources[20] = {
        "id": 20, "cname": "cdn.example.com",
        "originProtocol": "HTTPS", "originGroup": {"id": gid},
        "active": True, "proxy_ssl_enabled": False,
        "sslEnabled": True, "sslData": 900, "options": {},
    }
    client.calls.clear()
    dns = FakeDnsClient()
    res = gcore_cdn.setup("cdn.example.com",
                          **_setup_kwargs(client, dns, max_polls=1))
    assert res["paused"] is False
    assert not any(c[0] == "create_le_ssl" for c in client.calls)
    assert not any(c[0] == "attach_le_cert" for c in client.calls)
    assert gcore_cdn.load_state()["ssl"]["le_id"] == 900


def test_le_expired_or_foreign_existing_not_reused(env):
    client = FakeClient()
    client.ssls[901] = {
        "id": 901, "automated": True,
        "cert_subject_cn": "other.example",
        "validity_not_after": "2099-01-01T00:00:00Z",
    }
    group = client.create_origin_group("vwn-cdn.example.com",
                                       "1.2.3.4:443")
    client.resources[20] = {
        "id": 20, "cname": "cdn.example.com",
        "originProtocol": "HTTPS", "originGroup": {"id": group["id"]},
        "active": True, "proxy_ssl_enabled": False,
        "sslEnabled": True, "sslData": 901, "options": {},
    }
    client.calls.clear()
    dns = FakeDnsClient()
    res = gcore_cdn.setup("cdn.example.com", **_setup_kwargs(client, dns))
    assert res["paused"] is False
    assert any(c[0] == "create_le_ssl" for c in client.calls)


def test_le_force_retry_400_waits_for_attempt(env):
    client = FakeClient()
    same = {"latest_status": {"status": "FAILED", "id": 1,
                              "error": "dns"}}
    client.ssl_status = [same, {"latest_status": {"status": "DONE"}}]
    client.force_retry_errors = [
        gcore_cdn.GcoreError("issuing in progress", status=400)]
    dns = FakeDnsClient()
    msgs = []
    res = gcore_cdn.setup(
        "cdn.example.com",
        **_setup_kwargs(client, dns, poll_interval=0, max_polls=5,
                        max_force_retries=2, progress=msgs.append))
    assert res["paused"] is False
    assert client.force_retry_count == 0
    assert any("force-retry" in m and "400" in m for m in msgs)


def test_le_force_retry_429_does_not_abort(env):
    client = FakeClient()
    same = {"latest_status": {"status": "FAILED", "id": 1,
                              "error": "dns"}}
    client.ssl_status = [same, {"latest_status": {"status": "DONE"}}]
    client.force_retry_errors = [
        gcore_cdn.GcoreError("limit", status=429)]
    dns = FakeDnsClient()
    msgs = []
    res = gcore_cdn.setup(
        "cdn.example.com",
        **_setup_kwargs(client, dns, poll_interval=0, max_polls=5,
                        max_force_retries=2, progress=msgs.append))
    assert res["paused"] is False
    assert client.force_retry_count == 0
    assert any("force-retry" in m and "429" in m for m in msgs)


def test_le_terminal_failed_does_not_force_retry(env):
    client = FakeClient()
    client.ssl_status = [{
        "active": False, "finished": "2026-12-29T10:00:00Z",
        "latest_status": {"status": "FAILED", "error": "ValidationIssue",
                          "id": 1},
    }]
    dns = FakeDnsClient()
    with pytest.raises(gcore_cdn.GcoreError, match="FAILED"):
        gcore_cdn.setup("cdn.example.com",
                        **_setup_kwargs(client, dns, max_force_retries=2))
    assert client.force_retry_count == 0
    assert gcore_cdn.load_state()["ssl"]["status"] == "failed"


def test_le_done_but_resource_not_updated_is_pending(env):
    client = FakeClient()
    client.hide_ssl_resource = True
    dns = FakeDnsClient()
    res = gcore_cdn.setup(
        "cdn.example.com",
        **_setup_kwargs(client, dns, max_polls=2, poll_interval=0))
    assert res["paused"] is True and res["stage"] == "ssl_pending"
    assert gcore_cdn.load_state()["ssl"]["status"] == "pending"
    client.hide_ssl_resource = False
    res2 = gcore_cdn.setup(
        "cdn.example.com",
        **_setup_kwargs(client, dns, max_polls=2, poll_interval=0))
    assert res2["paused"] is False
    assert gcore_cdn.load_state()["ssl"]["status"] == "active"


def test_le_same_failed_attempt_after_force_retry_is_pending(env):
    client = FakeClient()
    same = {"latest_status": {"status": "FAILED", "id": 1,
                              "error": "dns"}}
    client.ssl_status = [same, same, {"latest_status": {"status": "DONE"}}]
    dns = FakeDnsClient()
    res = gcore_cdn.setup(
        "cdn.example.com",
        **_setup_kwargs(client, dns, poll_interval=0, max_polls=5,
                        max_force_retries=2))
    assert res["paused"] is False
    assert client.force_retry_count == 1


def test_manual_dns_after_previous_gcore_applied_checks_dns(env):
    client = FakeClient()
    dns = FakeDnsClient()
    checks = []
    kw = _setup_kwargs(client, dns, check_dns=lambda d, t: (
        checks.append((d, t)) or True))
    first = gcore_cdn.setup("cdn.example.com", **kw)
    assert first["paused"] is False
    checks.clear()
    # состояние было mode=gcore/status=applied; теперь manual -> проверка dig
    second = gcore_cdn.setup(
        "cdn.example.com",
        **_setup_kwargs(client, dns, dns_mode="manual",
                        check_dns=lambda d, t: (checks.append((d, t)) or True)))
    assert second["paused"] is False
    assert checks, "manual после gcore должен проверять DNS"
    st = gcore_cdn.load_state()
    assert st["dns"]["mode"] == "manual" and st["dns"]["status"] == "applied"


def test_dns_ns_preflight_warns_on_non_gcore_ns(env, monkeypatch):
    client = FakeClient()
    dns = FakeDnsClient()
    monkeypatch.setattr(gcore_cdn, "_check_ns",
                        lambda domain: (False, ["ns1.other.example"]))
    msgs = []
    res = gcore_cdn.setup(
        "cdn.example.com",
        **_setup_kwargs(client, dns, progress=msgs.append))
    assert res["paused"] is False
    assert any("NS" in m and "Gcore" in m for m in msgs)
    assert "ns1.other.example" in gcore_cdn.load_state().get("ns_warning", "")


def test_dns_state_filters_existing_target_cname(env):
    from vwn.modules import cdn_dns
    client = FakeClient()
    dns = FakeDnsClient(rrsets=[{
        "name": "cdn.example.com", "type": "CNAME", "ttl": 300,
        "resource_records": [{"content": ["cl-test.gcorecdn.com"]}]}])
    state = {
        "domain": "cdn.example.com",
        "dns": {
            "zone": "cdn.example.com",
            "mode": "gcore",
            "status": "applied",
            "previous_records": [
                {"name": "cdn.example.com", "type": "CNAME", "ttl": 300,
                 "resource_records": [{"content": ["cl-test.gcorecdn.com"]}]},
                {"name": "cdn.example.com", "type": "A", "ttl": 60,
                 "resource_records": [{"content": ["1.2.3.4"]}]},
            ],
        },
    }
    import copy as _copy
    res = gcore_cdn.ensure_dns(
        client, state, "cdn.example.com", "cl-test.gcorecdn.com",
        dns_mode="gcore", confirm=lambda p: True,
        dns_client=dns, check_dns=lambda d, t: True)
    assert res["paused"] is False
    prev = state["dns"]["previous_records"]
    assert not any(r["type"] == "CNAME" for r in prev)
    assert any(r["type"] == "A" for r in prev)
    assert cdn_dns.filter_snapshot(
        [{"type": "CNAME", "name": "cdn.example.com",
          "resource_records": [{"content": ["CL-TEST.gcorecdn.com."]}]}],
        "cl-test.gcorecdn.com") == []


def test_return_to_cloudflare_restores_prev_connect_host_and_state(
        env, monkeypatch):
    gcore_cdn.save_state({
        "domain": "cdn.example.com", "active": True, "stage": "active",
        "prev_connect_host": "1.1.1.1",
        "dns": {"mode": "gcore", "status": "applied"},
    })
    config.vwn_conf_set("CDN_PROVIDER", "gcore")
    events = []

    def fake_set_provider(p):
        events.append(("provider", p))
        config.vwn_conf_set("CDN_PROVIDER", p)

    monkeypatch.setattr(cdn, "set_provider", fake_set_provider)
    monkeypatch.setattr(cdn, "apply_ip",
                        lambda ip: events.append(("apply", ip)) or True)
    res = gcore_cdn.return_to_cloudflare()
    assert res["connect_host"] == "1.1.1.1"
    assert ("provider", "cloudflare") in events
    assert ("apply", "1.1.1.1") in events
    st = gcore_cdn.load_state()
    assert st["active"] is False and st["stage"] == "returned"
    status = gcore_cdn.status()
    assert status["provider"] == "cloudflare"
    assert status["active"] is False and status["stage"] == "returned"


def test_return_to_cloudflare_invalid_prev_falls_back(env, monkeypatch):
    found = env / "cdn_found.txt"
    found.write_text("2.2.2.2 10 US\n", encoding="utf-8")
    monkeypatch.setattr(cdn, "FOUND_FILE", str(found))
    gcore_cdn.save_state({"domain": "cdn.example.com", "active": True,
                          "stage": "active", "prev_connect_host": "bad"})
    config.vwn_conf_set("CDN_PROVIDER", "gcore")
    monkeypatch.setattr(cdn, "set_provider",
                        lambda p: config.vwn_conf_set("CDN_PROVIDER", p))
    monkeypatch.setattr(cdn, "find_best", lambda mode, cur="": "2.2.2.2")
    applied = []
    monkeypatch.setattr(cdn, "apply_ip",
                        lambda ip: (False if ip == "bad"
                                    else applied.append(ip) or True))
    res = gcore_cdn.return_to_cloudflare()
    assert res["connect_host"] == "2.2.2.2"
    assert applied == ["2.2.2.2"]


def test_return_to_cloudflare_without_prev_uses_cf_found(env, monkeypatch):
    import pathlib
    found = env / "cdn_found.txt"
    found.write_text("2.2.2.2 10 US\n3.3.3.3 20 US\n", encoding="utf-8")
    monkeypatch.setattr(cdn, "FOUND_FILE", str(found))
    gcore_cdn.save_state({"domain": "cdn.example.com",
                          "active": True, "stage": "active"})
    config.vwn_conf_set("CDN_PROVIDER", "gcore")
    applied = []
    monkeypatch.setattr(cdn, "set_provider",
                        lambda p: config.vwn_conf_set("CDN_PROVIDER", p))
    monkeypatch.setattr(cdn, "find_best", lambda mode, cur="": "2.2.2.2")
    monkeypatch.setattr(cdn, "apply_ip",
                        lambda ip: applied.append(ip) or True)
    res = gcore_cdn.return_to_cloudflare()
    assert res["connect_host"] == "2.2.2.2"
    assert applied == ["2.2.2.2"]
    st = gcore_cdn.load_state()
    assert st["active"] is False and st["stage"] == "returned"


def test_return_to_cloudflare_without_prev_falls_back_to_find_best(
        env, monkeypatch):
    import pathlib
    found = env / "cdn_found.txt"
    found.write_text("", encoding="utf-8")
    monkeypatch.setattr(cdn, "FOUND_FILE", str(found))
    monkeypatch.setattr(cdn, "saved_cf_candidate", None, raising=False)
    gcore_cdn.save_state({"domain": "cdn.example.com",
                          "active": True, "stage": "active"})
    config.vwn_conf_set("CDN_PROVIDER", "gcore")
    monkeypatch.setattr(cdn, "set_provider",
                        lambda p: config.vwn_conf_set("CDN_PROVIDER", p))
    monkeypatch.setattr(cdn, "find_best", lambda mode, cur="": "4.4.4.4")
    applied = []
    monkeypatch.setattr(cdn, "apply_ip",
                        lambda ip: applied.append(ip) or True)
    res = gcore_cdn.return_to_cloudflare()
    assert res["connect_host"] == "4.4.4.4"
    assert applied == ["4.4.4.4"]


def test_custom_cert_error_redacts_private_key_and_cert(monkeypatch):
    body = json.dumps({
        "message": "bad request: SECRET_KEY_VALUE",
        "sslPrivateKey": "SECRET_KEY_VALUE",
        "sslCertificate": "SECRET_CERT_VALUE",
        "details": {"sslPrivateKey": "SECRET_KEY_VALUE",
                    "nested": ["SECRET_CERT_VALUE"]},
    }).encode("utf-8")
    err = HTTPError("https://api.gcore.com/cdn/sslData", 400, "Bad",
                    {}, io.BytesIO(body))
    monkeypatch.setattr(gcore_cdn, "urlopen",
                        lambda *a, **k: (_ for _ in ()).throw(err))
    client = gcore_cdn.GcoreClient(token="T", min_interval=0)
    with pytest.raises(gcore_cdn.GcoreError) as excinfo:
        client.create_custom_ssl("n", "SECRET_CERT_VALUE", "SECRET_KEY_VALUE")
    exc = excinfo.value
    text = str(exc)
    assert "SECRET_KEY_VALUE" not in text
    assert "SECRET_CERT_VALUE" not in text
    assert exc.body["sslPrivateKey"] == "<hidden>"
    assert exc.body["sslCertificate"] == "<hidden>"
    assert exc.body["details"]["sslPrivateKey"] == "<hidden>"
    assert exc.body["details"]["nested"] == ["<hidden>"]
    assert "SECRET_KEY_VALUE" not in json.dumps(exc.body)
    assert "<hidden>" in text


def test_custom_cert_paths_saved_and_reused_on_resume(env):
    cert = env / "cert.pem"
    key = env / "key.pem"
    cert.write_text("CERTPEM", encoding="utf-8")
    key.write_text("KEYPEM", encoding="utf-8")
    client = FakeClient()
    client.ssl_status = [
        {"latest_status": {"status": "FAILED", "error": "x"}},
        {"latest_status": {"status": "FAILED", "error": "x"}},
    ]
    dns = FakeDnsClient()
    res = gcore_cdn.setup(
        "cdn.example.com",
        **_setup_kwargs(client, dns, max_force_retries=0,
                        custom_cert=(str(cert), str(key))))
    assert res["paused"] is False
    st = gcore_cdn.load_state()
    assert st["custom_cert"] == {"cert": str(cert), "key": str(key)}
    assert st["ssl"]["mode"] == "custom"
    # resume без явного custom_cert: пути берутся из state, custom не теряется
    calls_before = len(client.calls)
    res2 = gcore_cdn.setup(
        "cdn.example.com",
        **_setup_kwargs(client, dns, max_force_retries=0))
    assert res2["paused"] is False
    assert not any(c[0] in ("create_le_ssl", "create_custom_ssl")
                   for c in client.calls[calls_before:])


# ── Pinned apex A: setup migration, guards, rollback, teardown ─────

def _activate_stubs(monkeypatch, ip="5.5.5.5"):
    def fake_set_provider(p):
        config.vwn_conf_set("CDN_PROVIDER", p)

    monkeypatch.setattr(cdn, "gcore_ips", lambda refresh=False: [ip])
    monkeypatch.setattr(cdn, "scan", lambda *a, **k: 0)
    monkeypatch.setattr(cdn, "find_best_for_domain", lambda *a, **k: ip)
    monkeypatch.setattr(cdn, "set_provider", fake_set_provider)
    monkeypatch.setattr(cdn, "apply_ip", lambda v: True)
    monkeypatch.setattr(cdn, "set_mode", lambda mode: None)


def test_setup_gcore_dns_migrates_cname_to_a_after_activation(env, monkeypatch):
    client = FakeClient()
    dns = FakeDnsClient()
    _activate_stubs(monkeypatch, "5.5.5.5")
    res = gcore_cdn.setup(
        "cdn.example.com",
        **_setup_kwargs(client, dns, activate=True))
    assert res["paused"] is False and res["edge_ip"] == "5.5.5.5"
    st = gcore_cdn.load_state()
    assert st["dns"]["record_type"] == "a"
    assert st["dns"]["managed_ip"] == "5.5.5.5"
    assert st["dns"]["target"] == "cl-test.gcorecdn.com"
    assert st["dns"]["auto_pin"] is True
    assert st["dns"]["previous_records"] == []
    puts = [c for c in dns.calls if c[0] == "put_rrset"]
    assert puts[0][3] == "CNAME"
    assert any(c[3] == "A" for c in puts)
    assert any(c[0] == "delete_rrset" and c[3] == "CNAME"
               for c in dns.calls)
    assert [r["type"] for r in dns.rrsets] == ["A"]
    assert dns.rrsets[0]["resource_records"][0]["content"] == ["5.5.5.5"]


def test_resume_record_type_a_does_not_rewrite_cname(env, monkeypatch):
    target = "cl-test.gcorecdn.com"
    gcore_cdn.save_state({
        "domain": "cdn.example.com",
        "dns": {
            "mode": "gcore", "zone": "cdn.example.com",
            "record_type": "a", "managed_ip": "5.5.5.5",
            "target": target, "auto_pin": True, "status": "applied",
            "previous_records": [],
        },
    })
    client = FakeClient()
    dns = FakeDnsClient(rrsets=[{
        "name": "cdn.example.com", "type": "A", "ttl": 300,
        "resource_records": [{"content": ["5.5.5.5"], "enabled": True}]}])
    res = gcore_cdn.setup(
        "cdn.example.com",
        **_setup_kwargs(client, dns, activate=False))
    assert res["paused"] is False
    assert not any(c[0] == "put_rrset" and c[3] == "CNAME"
                   for c in dns.calls)
    st = gcore_cdn.load_state()
    assert st["dns"]["record_type"] == "a"
    assert st["dns"]["managed_ip"] == "5.5.5.5"


def test_sync_dns_guards_skip_without_dns_calls(env):
    target = "cl-test.gcorecdn.com"
    base_state = {
        "domain": "cdn.example.com",
        "account_cname": target,
        "dns": {
            "mode": "gcore", "zone": "cdn.example.com",
            "record_type": "a", "managed_ip": "5.5.5.5",
            "target": target, "auto_pin": True, "status": "applied",
        },
    }

    def check(state, ip="6.6.6.6", allow_migration=False):
        dns = FakeDnsClient()
        ok = gcore_cdn.sync_dns_for_ip(
            ip, state=copy.deepcopy(state), dns_client=dns,
            allow_migration=allow_migration)
        assert ok is False and dns.calls == []

    config.vwn_conf_set("CDN_PROVIDER", "cloudflare")
    check(base_state)
    config.vwn_conf_set("CDN_PROVIDER", "gcore")
    st = copy.deepcopy(base_state)
    st["dns"]["mode"] = "manual"
    check(st)
    config.vwn_conf_set("DOMAIN", "cdn.example.com")
    check(base_state)
    config.vwn_conf_set("DOMAIN", "vpn.example.com")
    check(base_state, ip="not-an-ip")
    st = copy.deepcopy(base_state)
    st["dns"]["auto_pin"] = False
    check(st)
    st = copy.deepcopy(base_state)
    st["dns"]["record_type"] = "cname"
    check(st)


def test_sync_dns_error_sets_last_error_best_effort(env):
    target = "cl-test.gcorecdn.com"
    config.vwn_conf_set("CDN_PROVIDER", "gcore")
    config.vwn_conf_set("DOMAIN", "vpn.example.com")
    state = {
        "domain": "cdn.example.com",
        "account_cname": target,
        "dns": {
            "mode": "gcore", "zone": "cdn.example.com",
            "record_type": "a", "managed_ip": "5.5.5.5",
            "target": target, "auto_pin": True, "status": "applied",
        },
    }

    class FailPut(FakeDnsClient):
        def put_rrset(self, zone, name, rtype, resource_records, ttl=300,
                      meta=None):
            raise RuntimeError("DNS API 500")

    dns = FailPut(rrsets=[{
        "name": "cdn.example.com", "type": "A", "ttl": 300,
        "resource_records": [{"content": ["5.5.5.5"], "enabled": True}]}])
    ok = gcore_cdn.sync_dns_for_ip(
        "6.6.6.6", state=state, dns_client=dns,
        check_dns=lambda d, ip: True)
    assert ok is False
    assert "DNS API 500" in state["dns"]["last_error"]
    assert state["dns"]["status"] == "pending"
    saved = gcore_cdn.load_state()
    assert "DNS API 500" in saved["dns"]["last_error"]


def test_rollback_to_cname_sets_auto_pin_false_and_stops_sync(env):
    target = "cl-test.gcorecdn.com"
    config.vwn_conf_set("CDN_PROVIDER", "gcore")
    gcore_cdn.save_state({
        "domain": "cdn.example.com",
        "account_cname": target,
        "dns": {
            "mode": "gcore", "zone": "cdn.example.com",
            "record_type": "a", "managed_ip": "5.5.5.5",
            "target": target, "auto_pin": True, "status": "applied",
            "previous_records": [],
        },
    })
    dns = FakeDnsClient(rrsets=[{
        "name": "cdn.example.com", "type": "A", "ttl": 300,
        "resource_records": [{"content": ["5.5.5.5"], "enabled": True}]}])
    res = gcore_cdn.rollback_to_cname(
        "cdn.example.com", client=FakeClient(), dns_client=dns,
        confirm=lambda p: True, check_dns=lambda d, t: True)
    assert res["record_type"] == "cname" and res["auto_pin"] is False
    st = gcore_cdn.load_state()
    assert st["dns"]["record_type"] == "cname"
    assert st["dns"]["auto_pin"] is False
    assert st["dns"]["managed_ip"] is None
    assert any(c[0] == "put_rrset" and c[3] == "CNAME"
               and c[4][0]["content"] == [target] for c in dns.calls)
    assert [r["type"] for r in dns.rrsets] == ["CNAME"]
    calls_before = len(dns.calls)
    assert gcore_cdn.sync_dns_for_ip(
        "6.6.6.6", state=st, dns_client=dns) is False
    assert len(dns.calls) == calls_before


def test_teardown_restores_snapshot_a_with_meta(env, monkeypatch):
    target = "cl-test.gcorecdn.com"
    gcore_cdn.save_state({
        "domain": "cdn.example.com",
        "account_cname": target,
        "dns": {
            "mode": "gcore", "zone": "cdn.example.com",
            "record_type": "a", "managed_ip": "5.5.5.5",
            "target": target, "auto_pin": True, "status": "applied",
            "previous_records": [{
                "name": "cdn.example.com", "type": "A", "ttl": 60,
                "meta": {"geo": "eu"},
                "resource_records": [{"content": ["1.2.3.4"],
                                      "enabled": True}]}],
        },
    })
    config.vwn_conf_set("CDN_PROVIDER", "gcore")
    monkeypatch.setattr(cdn, "set_provider", lambda p: None)
    dns = FakeDnsClient(rrsets=[{
        "name": "cdn.example.com", "type": "A", "ttl": 300,
        "resource_records": [{"content": ["5.5.5.5"], "enabled": True}]}])
    res = gcore_cdn.teardown(
        "cdn.example.com", client=FakeClient(), dns_client=dns,
        confirm=lambda p: True)
    assert res["dns_restored"] is True
    puts = [c for c in dns.calls if c[0] == "put_rrset"]
    assert any(c[3] == "A" and c[4][0]["content"] == ["1.2.3.4"]
               for c in puts)
    assert dns.rrsets[0]["meta"] == {"geo": "eu"}
    assert all(r["type"] != "A" or r["resource_records"][0]["content"] != ["5.5.5.5"]
               for r in dns.rrsets)


def test_setup_failure_after_migration_rolls_back_dns_and_provider(
        env, monkeypatch):
    client = FakeClient()
    dns = FakeDnsClient()
    _activate_stubs(monkeypatch, "5.5.5.5")
    orig_save = gcore_cdn.save_state
    failed = {"once": False}

    def flaky_save(st):
        if (not failed["once"] and st.get("stage") == "active"
                and st.get("active") is True):
            failed["once"] = True
            raise RuntimeError("save boom")
        return orig_save(st)

    monkeypatch.setattr(gcore_cdn, "save_state", flaky_save)
    with pytest.raises(RuntimeError, match="save boom"):
        gcore_cdn.setup(
            "cdn.example.com",
            **_setup_kwargs(client, dns, activate=True))
    st = gcore_cdn.load_state()
    assert st["dns"]["record_type"] == "cname"
    assert st["dns"]["auto_pin"] is False
    assert any(c[0] == "put_rrset" and c[3] == "CNAME"
               and c[4][0]["content"] == ["cl-test.gcorecdn.com"]
               for c in dns.calls)
    assert config.vwn_conf_get("CDN_PROVIDER") == "cloudflare"
    rows = [r for r in dns.rrsets if r["type"] == "A"]
    assert not rows


# ── Аудит: терминальность SSL, подтверждения, локи, state ─────────

def test_le_finished_false_is_not_terminal(env):
    client = FakeClient()
    client.ssl_status = [
        {"finished": False,
         "latest_status": {"status": "FAILED", "error": "x", "id": 1}},
        {"finished": False, "latest_status": {"status": "DONE"}},
    ]
    dns = FakeDnsClient()
    res = gcore_cdn.setup(
        "cdn.example.com",
        **_setup_kwargs(client, dns, max_force_retries=2))
    assert res["paused"] is False
    assert client.force_retry_count == 1


def test_ensure_origin_group_disabled_source_requires_confirm(env):
    client = FakeClient()
    group = client.create_origin_group("vwn-cdn.example.com", "1.2.3.4:443")
    gid = group["id"]
    client.origin_groups[gid]["sources"][0]["enabled"] = False
    seen = []
    with pytest.raises(gcore_cdn.GcoreError, match="отклонено"):
        gcore_cdn.ensure_origin_group(
            client, "cdn.example.com", "1.2.3.4",
            confirm=lambda payload: seen.append(payload) or False)
    assert seen and seen[0]["type"] == "origin_sources"
    assert client.origin_groups[gid]["sources"][0]["enabled"] is False


def test_rollback_rejects_other_domain(env):
    gcore_cdn.save_state({
        "domain": "cdn.example.com",
        "dns": {
            "mode": "gcore", "zone": "cdn.example.com",
            "record_type": "a", "managed_ip": "5.5.5.5",
            "target": "cl-test.gcorecdn.com", "auto_pin": True,
            "status": "applied",
        },
    })
    dns = FakeDnsClient(rrsets=[{
        "name": "cdn.example.com", "type": "A", "ttl": 300,
        "resource_records": [{"content": ["5.5.5.5"], "enabled": True}]}])
    with pytest.raises(gcore_cdn.GcoreError, match="другому домену"):
        gcore_cdn.rollback_to_cname(
            "other.example", client=FakeClient(), dns_client=dns,
            confirm=lambda payload: True, check_dns=lambda d, t: True)
    assert not any(c[0] in ("put_rrset", "delete_rrset")
                   for c in dns.calls)


def test_sync_dns_rejects_explicit_other_domain(env):
    target = "cl-test.gcorecdn.com"
    config.vwn_conf_set("CDN_PROVIDER", "gcore")
    config.vwn_conf_set("DOMAIN", "vpn.example.com")
    gcore_cdn.save_state({
        "domain": "cdn.example.com",
        "dns": {
            "mode": "gcore", "zone": "cdn.example.com",
            "record_type": "a", "managed_ip": "5.5.5.5",
            "target": target, "auto_pin": True, "status": "applied",
        },
    })
    dns = FakeDnsClient(rrsets=[{
        "name": "cdn.example.com", "type": "A", "ttl": 300,
        "resource_records": [{"content": ["5.5.5.5"], "enabled": True}]}])
    ok = gcore_cdn.sync_dns_for_ip(
        "6.6.6.6", domain="other.example", dns_client=dns,
        check_dns=lambda d, ip: True)
    assert ok is False
    assert not any(c[0] in ("put_rrset", "delete_rrset")
                   for c in dns.calls)


def test_options_static_sni_requires_confirm(env):
    client = FakeClient()
    group = client.create_origin_group("vwn-cdn.example.com", "1.2.3.4:443")
    gid = group["id"]
    opts = dict(gcore_cdn.desired_options("cdn.example.com"))
    opts["sni"] = {"enabled": True, "sni_type": "static",
                   "custom_hostname": "old.example"}
    client.resources[20] = {
        "id": 20, "cname": "cdn.example.com",
        "originProtocol": "HTTPS", "originGroup": {"id": gid},
        "active": True, "proxy_ssl_enabled": False,
        "sslEnabled": False, "options": opts,
    }
    seen = []

    def confirm(payload):
        seen.append(payload)
        return False

    dns = FakeDnsClient()
    with pytest.raises(gcore_cdn.GcoreError, match="отклонено"):
        gcore_cdn.setup(
            "cdn.example.com",
            **_setup_kwargs(client, dns, confirm=confirm))
    assert any(p.get("type") == "options" for p in seen)
    assert client.resources[20]["options"]["sni"]["sni_type"] == "static"


def test_setup_preflight_failure_does_not_persist_domain(env):
    client = FakeClient()
    client.me["service"]["status"] = "new"
    dns = FakeDnsClient()
    with pytest.raises(gcore_cdn.GcoreError, match="не активна"):
        gcore_cdn.setup("cdn.example.com", **_setup_kwargs(client, dns))
    assert gcore_cdn.load_state() == {}


def test_pause_resets_active_flag(env):
    gcore_cdn.save_state({
        "domain": "cdn.example.com", "active": True, "stage": "active",
        "ssl": {"mode": "le", "le_id": 555, "status": "active",
                "prevalidated": True},
        "dns": {"mode": "gcore", "zone": "cdn.example.com",
                "record_type": "cname", "target": "cl-test.gcorecdn.com",
                "auto_pin": True, "status": "applied",
                "previous_records": []},
    })
    client = FakeClient()
    client.ssl_status = [{"active": True, "latest_status": None}]
    dns = FakeDnsClient()
    res = gcore_cdn.setup(
        "cdn.example.com",
        **_setup_kwargs(client, dns, max_polls=1))
    assert res["paused"] is True and res["stage"] == "ssl_pending"
    assert gcore_cdn.load_state()["active"] is False


def test_rollback_waits_on_dns_lock(env):
    target = "cl-test.gcorecdn.com"
    gcore_cdn.save_state({
        "domain": "cdn.example.com",
        "dns": {
            "mode": "gcore", "zone": "cdn.example.com",
            "record_type": "a", "managed_ip": "5.5.5.5",
            "target": target, "auto_pin": True, "status": "applied",
        },
    })
    dns = FakeDnsClient(rrsets=[{
        "name": "cdn.example.com", "type": "A", "ttl": 300,
        "resource_records": [{"content": ["5.5.5.5"], "enabled": True}]}])
    assert cdn._try_lock(gcore_cdn.dns_lock_path()) is True
    try:
        with pytest.raises(gcore_cdn.GcoreError, match="уже выполняется"):
            gcore_cdn.rollback_to_cname(
                "cdn.example.com", client=FakeClient(), dns_client=dns,
                confirm=lambda p: True, check_dns=lambda d, t: True)
    finally:
        cdn._release_lock(gcore_cdn.dns_lock_path())
    assert dns.rrsets and dns.rrsets[0]["type"] == "A"


def test_teardown_waits_on_dns_lock(env):
    gcore_cdn.save_state({
        "domain": "cdn.example.com",
        "dns": {"mode": "gcore", "zone": "cdn.example.com",
                "previous_records": [], "managed_ip": "5.5.5.5",
                "target": "cl-test.gcorecdn.com"},
    })
    assert cdn._try_lock(gcore_cdn.dns_lock_path()) is True
    try:
        with pytest.raises(gcore_cdn.GcoreError, match="уже выполняется"):
            gcore_cdn.teardown(
                "cdn.example.com", client=FakeClient(),
                dns_client=FakeDnsClient(), confirm=lambda p: True)
    finally:
        cdn._release_lock(gcore_cdn.dns_lock_path())
    assert gcore_cdn.load_state().get("domain") == "cdn.example.com"


def test_sync_dns_reloads_state_after_lock(env, monkeypatch):
    target = "cl-test.gcorecdn.com"
    config.vwn_conf_set("CDN_PROVIDER", "gcore")
    config.vwn_conf_set("DOMAIN", "vpn.example.com")
    gcore_cdn.save_state({
        "domain": "cdn.example.com",
        "dns": {
            "mode": "gcore", "zone": "cdn.example.com",
            "record_type": "a", "managed_ip": "5.5.5.5",
            "target": target, "auto_pin": True, "status": "applied",
        },
    })
    real_load = gcore_cdn.load_state
    calls = []

    def fake_load():
        calls.append(1)
        st = real_load()
        if len(calls) > 1:
            st["dns"]["record_type"] = "cname"
            st["dns"]["auto_pin"] = False
        return st

    monkeypatch.setattr(gcore_cdn, "load_state", fake_load)
    dns = FakeDnsClient(rrsets=[{
        "name": "cdn.example.com", "type": "A", "ttl": 300,
        "resource_records": [{"content": ["5.5.5.5"], "enabled": True}]}])
    ok = gcore_cdn.sync_dns_for_ip(
        "6.6.6.6", dns_client=dns, check_dns=lambda d, ip: True)
    assert ok is False
    assert len(calls) >= 2
    assert not any(c[0] in ("put_rrset", "delete_rrset")
                   for c in dns.calls)


def test_teardown_gcore_without_snapshot_does_not_wipe_dns(env):
    config.vwn_conf_set("CDN_PROVIDER", "cloudflare")
    gcore_cdn.save_state({
        "domain": "cdn.example.com",
        "dns": {"mode": "gcore", "zone": "cdn.example.com",
                "record_type": "a", "managed_ip": "5.5.5.5",
                "target": "cl-test.gcorecdn.com", "auto_pin": True},
    })
    dns = FakeDnsClient(rrsets=[{
        "name": "cdn.example.com", "type": "A", "ttl": 300,
        "resource_records": [{"content": ["5.5.5.5"], "enabled": True}]}])
    res = gcore_cdn.teardown(
        "cdn.example.com", client=FakeClient(), dns_client=dns,
        confirm=lambda p: True)
    assert res["dns_restored"] is False
    assert not any(c[0] in ("put_rrset", "delete_rrset")
                   for c in dns.calls)
    assert not gcore_cdn.load_state()


def test_teardown_manual_after_gcore_restores_snapshot(env):
    config.vwn_conf_set("CDN_PROVIDER", "cloudflare")
    gcore_cdn.save_state({
        "domain": "cdn.example.com",
        "dns": {"mode": "manual", "zone": "cdn.example.com",
                "record_type": "a", "managed_ip": "5.5.5.5",
                "target": "cl-test.gcorecdn.com", "auto_pin": True,
                "previous_records": [{
                    "name": "cdn.example.com", "type": "A", "ttl": 60,
                    "resource_records": [{"content": ["1.2.3.4"],
                                          "enabled": True}]}]},
    })
    dns = FakeDnsClient(rrsets=[{
        "name": "cdn.example.com", "type": "A", "ttl": 300,
        "resource_records": [{"content": ["5.5.5.5"], "enabled": True}]}])
    res = gcore_cdn.teardown(
        "cdn.example.com", client=FakeClient(), dns_client=dns,
        confirm=lambda p: True)
    assert res["dns_restored"] is True
    assert [r["type"] for r in dns.rrsets] == ["A"]
    assert dns.rrsets[0]["resource_records"][0]["content"] == ["1.2.3.4"]


def test_ensure_resource_propagates_non_404_fetch_error(env):
    client = FakeClient()

    def get_resource(rid):
        if rid == 999:
            raise gcore_cdn.GcoreError("api 500", status=500)
        return FakeClient.get_resource(client, rid)

    client.get_resource = get_resource
    with pytest.raises(gcore_cdn.GcoreError, match="api 500"):
        gcore_cdn.ensure_resource(
            client, {"resource_id": 999}, "cdn.example.com", "1.2.3.4",
            confirm=lambda payload: True)
    assert not any(c[0] == "create_resource" for c in client.calls)


def test_setup_recreates_missing_origin_group_with_confirm(env):
    client = FakeClient()
    client.resources[20] = {
        "id": 20, "cname": "cdn.example.com",
        "originProtocol": "HTTPS", "originGroup": {"id": 999},
        "active": True, "proxy_ssl_enabled": False,
        "sslEnabled": False, "options": {},
    }
    seen = []

    def confirm(payload):
        seen.append(payload.get("type"))
        return True

    dns = FakeDnsClient()
    res = gcore_cdn.setup(
        "cdn.example.com",
        **_setup_kwargs(client, dns, confirm=confirm))
    assert res["paused"] is False
    st = gcore_cdn.load_state()
    assert st["resource_id"] == 20
    gid = st["origin_group_id"]
    assert gid != 999
    assert gcore_cdn._group_id_from_resource(
        client.resources[20]) == gid
    assert "resource_top" in seen
