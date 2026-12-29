"""Gcore CDN: API-клиент, мастер настройки, статус, возврат и teardown.

Токен хранится в vwn.conf как GCORE_API_KEY (0600; в report маскируется).
State: /usr/local/etc/xray/gcore_cdn_state.json (0600).
"""

from __future__ import annotations

import contextlib
import datetime
import ipaddress
import json
import logging
import os
import re
import time
import urllib.parse
from pathlib import Path
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen

from vwn.core import config
from vwn.core.atomic import write_atomic
from vwn.core.validate import validate_domain

_logger = logging.getLogger(__name__)

API_BASE = "https://api.gcore.com"
MIN_INTERVAL = 0.26  # < 4 req/s
MAX_FORCE_RETRIES = 2
DEFAULT_READ_TIMEOUT = "120s"
FALLBACK_READ_TIMEOUT = "30s"

_STATE_NAME = "gcore_cdn_state.json"
_LOCK_NAME = ".vwn-gcore-setup.lock"
_DNS_LOCK_NAME = ".vwn-gcore-dns.lock"


class GcoreError(RuntimeError):
    def __init__(self, message: str, status: int | None = None,
                 body=None, retry_after: float | None = None):
        super().__init__(message)
        self.message = message
        self.status = status
        self.body = body
        self.retry_after = retry_after


# ── Token / state / lock ───────────────────────────────────────────

def get_token() -> str:
    return (config.vwn_conf_get("GCORE_API_KEY") or "").strip()


def set_token(token: str) -> None:
    tok = (token or "").strip()
    if not tok:
        raise ValueError("Gcore API-токен пуст")
    if any(ch.isspace() for ch in tok):
        raise ValueError("Gcore API-токен не должен содержать пробелы/переводы строк")
    config.vwn_conf_set("GCORE_API_KEY", tok)


def state_path() -> str:
    return os.path.join(config.XRAY_DIR, _STATE_NAME)


def lock_path() -> str:
    return os.path.join(config.XRAY_DIR, _LOCK_NAME)


def dns_lock_path() -> str:
    return os.path.join(config.XRAY_DIR, _DNS_LOCK_NAME)


def dns_record_type(dns_state: dict | None) -> str:
    """Тип apex-записи в state: a | cname (legacy без поля = cname)."""
    raw = str((dns_state or {}).get("record_type") or "").strip().lower()
    return "a" if raw == "a" else "cname"


def dns_target(state: dict | None) -> str:
    st = state or {}
    dns = st.get("dns") or {}
    return str(dns.get("target") or st.get("account_cname") or "").strip()


def load_state() -> dict:
    path = state_path()
    try:
        with open(path, encoding="utf-8") as fh:
            data = json.load(fh)
        return data if isinstance(data, dict) else {}
    except (OSError, ValueError):
        return {}


def save_state(state: dict) -> None:
    data = dict(state)
    data["updated_at"] = datetime.datetime.now(
        datetime.timezone.utc).isoformat(timespec="seconds")
    write_atomic(state_path(), json.dumps(data, indent=2, ensure_ascii=False),
                 mode=0o600)


def clear_state() -> None:
    Path(state_path()).unlink(missing_ok=True)


class _Lock:
    def __init__(self) -> None:
        self.path = lock_path()
        self._held = False

    def __enter__(self):
        from vwn.modules import cdn as _cdn
        if not _cdn._try_lock(self.path):
            raise GcoreError(
                "Мастер Gcore уже запущен (lock-file активен)")
        self._held = True
        return self

    def __exit__(self, *exc):
        if self._held:
            from vwn.modules import cdn as _cdn
            _cdn._release_lock(self.path)
            self._held = False
        return False


class _DnsLock:
    """Отдельный lock для DNS sync (setup уже держит _Lock)."""

    def __init__(self) -> None:
        self.path = dns_lock_path()
        self._held = False

    def __enter__(self):
        from vwn.modules import cdn as _cdn
        if not _cdn._try_lock(self.path):
            raise GcoreError("Синхронизация DNS Gcore уже выполняется")
        self._held = True
        return self

    def __exit__(self, *exc):
        if self._held:
            from vwn.modules import cdn as _cdn
            _cdn._release_lock(self.path)
            self._held = False
        return False


def _emit(progress, message: str) -> None:
    if callable(progress):
        try:
            progress(message)
        except Exception:
            _logger.debug("progress callback failed", exc_info=True)


# ── HTTP API client ────────────────────────────────────────────────

def _parse_body(raw) -> object:
    if raw is None:
        return None
    if isinstance(raw, bytes):
        try:
            text = raw.decode("utf-8")
        except UnicodeDecodeError:
            return raw
    else:
        text = str(raw)
    if not text.strip():
        return None
    try:
        return json.loads(text)
    except ValueError:
        return text


_SENSITIVE_KEYS = {
    "sslprivatekey", "sslcertificate", "privatekey", "private_key",
    "ssl_private_key", "ssl_certificate", "key", "cert",
}


def _is_sensitive_key(key) -> bool:
    norm = str(key).replace("_", "").lower()
    return norm in {x.replace("_", "") for x in _SENSITIVE_KEYS}


def _collect_secrets(value) -> list[str]:
    out: list[str] = []
    if isinstance(value, dict):
        for k, v in value.items():
            if _is_sensitive_key(k):
                if isinstance(v, str) and v:
                    out.append(v)
            else:
                out.extend(_collect_secrets(v))
    elif isinstance(value, (list, tuple)):
        for v in value:
            out.extend(_collect_secrets(v))
    return out


def _redact_text(text: str, secrets=()) -> str:
    out = text
    for key in ("sslPrivateKey", "sslCertificate", "ssl_private_key",
                "ssl_certificate", "privateKey"):
        pattern = (r'("?' + re.escape(key) + r'"?\s*[:=]\s*)'
                   r'"(?:[^"\\]|\\.)*"')
        out = re.sub(pattern, r'\1"<hidden>"', out)
    for secret in secrets or ():
        if secret:
            out = out.replace(secret, "<hidden>")
    return out


def _redact(value, secrets=()):
    if isinstance(value, dict):
        result = {}
        for k, v in value.items():
            if _is_sensitive_key(k):
                result[k] = "<hidden>"
            else:
                result[k] = _redact(v, secrets)
        return result
    if isinstance(value, list):
        return [_redact(v, secrets) for v in value]
    if isinstance(value, str):
        return _redact_text(value, secrets)
    return value


def _error_message(data, fallback: str) -> str:
    if isinstance(data, dict):
        for key in ("message", "error_description", "error", "detail"):
            val = data.get(key)
            if val:
                if isinstance(val, (dict, list)):
                    return json.dumps(val, ensure_ascii=False)
                return str(val)
        return json.dumps(data, ensure_ascii=False)
    if isinstance(data, str) and data.strip():
        return data.strip()
    return fallback


def _retry_after(data, headers) -> float | None:
    for src in (data,):
        if isinstance(src, dict):
            for key in ("retry_after", "retryAfter"):
                val = src.get(key)
                if isinstance(val, (int, float)):
                    return max(0.0, float(val))
    if headers is not None:
        val = headers.get("Retry-After") if hasattr(headers, "get") else None
        if val is not None:
            try:
                return max(0.0, float(val))
            except (TypeError, ValueError):
                pass
    return None


class GcoreClient:
    """stdlib urllib клиент Gcore API (CDN + DNS), троттлинг <4 rps."""

    def __init__(self, token: str | None = None, base: str = API_BASE,
                 timeout: float = 30.0, max_retries: int = 3,
                 min_interval: float = MIN_INTERVAL, sleep_fn=None):
        self._token = (token if token is not None else get_token()).strip()
        self.base = base.rstrip("/")
        self.timeout = timeout
        self.max_retries = max_retries
        self.min_interval = min_interval
        self._sleep = sleep_fn or time.sleep
        self._last = 0.0

    def __repr__(self) -> str:
        mark = "<set>" if self._token else "<empty>"
        return f"<GcoreClient base={self.base} token={mark}>"

    def _throttle(self) -> None:
        now = time.monotonic()
        wait = self.min_interval - (now - self._last)
        if wait > 0:
            self._sleep(wait)
            now = time.monotonic()
        self._last = now

    def request(self, method: str, path: str, data=None, params=None,
                retries: int | None = None):
        if not self._token:
            raise GcoreError(
                "GCORE_API_KEY не задан — укажите токен Gcore в мастере CDN")
        method = method.upper()
        url = (path if path.startswith("http")
               else self.base + "/" + path.lstrip("/"))
        if params:
            clean = {}
            for k, v in params.items():
                if v is None:
                    continue
                if isinstance(v, bool):
                    clean[k] = "true" if v else "false"
                else:
                    clean[k] = str(v)
            if clean:
                url += "?" + urllib.parse.urlencode(clean)
        body = None
        headers = {
            "Authorization": f"APIKey {self._token}",
            "Accept": "application/json",
            "User-Agent": "vwnpy",
        }
        request_secrets = _collect_secrets(data)
        if self._token:
            request_secrets.append(self._token)
        if data is not None:
            body = json.dumps(data).encode("utf-8")
            headers["Content-Type"] = "application/json"
        attempts = (self.max_retries if retries is None else retries) + 1
        last_exc: GcoreError | None = None
        for attempt in range(attempts):
            self._throttle()
            req = Request(url, data=body, headers=headers, method=method)
            try:
                resp = urlopen(req, timeout=self.timeout)
                try:
                    status = getattr(resp, "status", None)
                    if status is None:
                        status = getattr(resp, "code", 200)
                    raw = resp.read()
                finally:
                    close = getattr(resp, "close", None)
                    if callable(close):
                        try:
                            close()
                        except Exception:
                            pass
                if isinstance(status, int) and status >= 400:
                    parsed = _redact(_parse_body(raw), request_secrets)
                    msg = _redact_text(
                        _error_message(parsed, f"HTTP {status}"),
                        request_secrets)
                    raise GcoreError(msg, status=status, body=parsed,
                                     retry_after=_retry_after(parsed, None))
                return _parse_body(raw)
            except HTTPError as exc:
                raw = None
                try:
                    raw = exc.read()
                except Exception:
                    pass
                parsed = _redact(_parse_body(raw), request_secrets)
                status = int(exc.code)
                msg = _redact_text(
                    _error_message(parsed, f"Gcore API HTTP {status}"),
                    request_secrets)
                ra = _retry_after(parsed, getattr(exc, "headers", None))
                err = GcoreError(msg, status=status, body=parsed, retry_after=ra)
                retryable = (status == 429) or (500 <= status < 600)
                if method == "GET" and retryable and attempt < attempts - 1:
                    delay = ra if ra is not None else min(2 ** attempt, 8)
                    self._sleep(delay)
                    last_exc = err
                    continue
                if status in (401, 403) and not msg:
                    msg = "Токен Gcore недействителен или нет прав"
                raise GcoreError(msg, status=status, body=parsed,
                                 retry_after=ra) from None
            except URLError as exc:
                reason = getattr(exc, "reason", exc)
                raise GcoreError(f"Gcore API недоступен: {reason}") from None
            except TimeoutError:
                raise GcoreError("Gcore API: таймаут запроса") from None
        if last_exc is not None:
            raise last_exc
        raise GcoreError("Gcore API: запрос не выполнен")

    # ── CDN ────────────────────────────────────────────────────────

    def _paged(self, path: str, params: dict | None = None) -> list[dict]:
        rows: list[dict] = []
        offset = 0
        limit = 100
        for _ in range(100):
            q = dict(params or {})
            q["limit"] = limit
            q["offset"] = offset
            resp = self.request("GET", path, params=q)
            if isinstance(resp, list):
                rows.extend(r for r in resp if isinstance(r, dict))
                break
            if not isinstance(resp, dict):
                break
            page = resp.get("results")
            if page is None:
                if resp.get("id") is not None:
                    rows.append(resp)
                break
            rows.extend(r for r in page if isinstance(r, dict))
            count = resp.get("count")
            if resp.get("next") or (isinstance(count, int)
                                    and len(rows) < count and page):
                offset += len(page)
                if not page:
                    break
                continue
            break
        return rows

    def clients_me(self) -> dict:
        resp = self.request("GET", "/cdn/clients/me")
        return resp if isinstance(resp, dict) else {}

    def list_origin_groups(self, name: str | None = None) -> list[dict]:
        params = {"name": name} if name else None
        rows = self._paged("/cdn/origin_groups", params=params)
        if name:
            want = name.strip().lower()
            rows = [r for r in rows
                    if str(r.get("name", "")).strip().lower() == want]
        return rows

    def get_origin_group(self, group_id) -> dict:
        resp = self.request("GET", f"/cdn/origin_groups/{group_id}")
        return resp if isinstance(resp, dict) else {}

    def create_origin_group(self, name: str, source: str) -> dict:
        payload = {
            "name": name,
            "use_next": False,
            "sources": [{"source": source, "enabled": True}],
        }
        resp = self.request("POST", "/cdn/origin_groups", data=payload)
        return resp if isinstance(resp, dict) else {}

    def update_origin_group(self, group_id, sources: list[dict]) -> dict:
        resp = self.request("PATCH", f"/cdn/origin_groups/{group_id}",
                            data={"sources": sources})
        return resp if isinstance(resp, dict) else {}

    def delete_origin_group(self, group_id) -> None:
        self.request("DELETE", f"/cdn/origin_groups/{group_id}")

    def list_resources(self, cname: str | None = None) -> list[dict]:
        params: dict = {"deleted": "false"}
        if cname:
            params["cname"] = cname
        rows = self._paged("/cdn/resources", params=params)
        if cname:
            want = cname.strip().lower()
            rows = [r for r in rows
                    if str(r.get("cname", "")).strip().lower() == want
                    and not r.get("deleted")]
        return rows

    def get_resource(self, resource_id) -> dict:
        resp = self.request("GET", f"/cdn/resources/{resource_id}")
        return resp if isinstance(resp, dict) else {}

    def create_resource(self, payload: dict) -> dict:
        resp = self.request("POST", "/cdn/resources", data=payload)
        return resp if isinstance(resp, dict) else {}

    def patch_resource(self, resource_id, payload: dict) -> dict:
        resp = self.request("PATCH", f"/cdn/resources/{resource_id}",
                            data=payload)
        return resp if isinstance(resp, dict) else {}

    def delete_resource(self, resource_id) -> None:
        self.request("DELETE", f"/cdn/resources/{resource_id}")

    def create_le_ssl(self, name: str) -> dict:
        resp = self.request("POST", "/cdn/sslData",
                            data={"name": name, "automated": True})
        return resp if isinstance(resp, dict) else {}

    def prevalidate_le(self, resource_id) -> object:
        return self.request(
            "POST", f"/cdn/resources/{resource_id}/ssl/le/pre-validate")

    def attach_le_cert(self, resource_id, cert_id) -> dict:
        return self.patch_resource(
            resource_id, {"sslData": cert_id, "sslEnabled": True})

    def get_ssl_status(self, cert_id) -> object:
        return self.request("GET", f"/cdn/sslData/{cert_id}/status")

    def get_ssl_data(self, cert_id) -> dict:
        resp = self.request("GET", f"/cdn/sslData/{cert_id}")
        return resp if isinstance(resp, dict) else {}

    def force_retry_ssl(self, cert_id) -> object:
        return self.request("POST", f"/cdn/sslData/{cert_id}/force-retry")

    def create_custom_ssl(self, name: str, cert_pem: str,
                          key_pem: str) -> dict:
        resp = self.request("POST", "/cdn/sslData", data={
            "name": name,
            "sslCertificate": cert_pem,
            "sslPrivateKey": key_pem,
            "automated": False,
        })
        return resp if isinstance(resp, dict) else {}


# ── Options ────────────────────────────────────────────────────────

def desired_options(domain: str, read_timeout: str = DEFAULT_READ_TIMEOUT,
                    critical: bool = False) -> dict:
    opts = {
        "websockets": {"enabled": True, "value": True},
        "hostHeader": {"enabled": True, "value": domain},
        "allowedHttpMethods": {
            "enabled": True, "value": ["GET", "HEAD", "POST", "OPTIONS"]},
        "edge_cache_settings": {"enabled": True, "value": "0s"},
        "browser_cache_settings": {"enabled": True, "value": "0s"},
    }
    if critical:
        opts["proxy_read_timeout"] = {"enabled": True, "value": read_timeout}
        opts["use_dns01_le_challenge"] = {"enabled": True, "value": True}
        return opts
    opts.update({
        "gzipOn": {"enabled": False, "value": False},
        "proxy_read_timeout": {"enabled": True, "value": read_timeout},
        "proxy_connect_timeout": {"enabled": True, "value": "5s"},
        "use_dns01_le_challenge": {"enabled": True, "value": True},
    })
    return opts


def _opt_equal(key: str, cur, des: dict) -> bool:
    if not isinstance(cur, dict):
        return False
    if bool(cur.get("enabled", False)) != bool(des.get("enabled", False)):
        return False
    cv = cur.get("value")
    dv = des.get("value")
    if key == "hostHeader":
        return str(cv or "").strip().lower() == str(dv or "").strip().lower()
    if key in ("proxy_read_timeout", "proxy_connect_timeout",
               "edge_cache_settings", "browser_cache_settings"):
        return str(cv).strip().lower() == str(dv).strip().lower()
    if key in ("gzipOn", "websockets", "use_dns01_le_challenge"):
        return bool(cv) == bool(dv)
    if key == "allowedHttpMethods":
        return (sorted(str(x).upper() for x in (cv or []))
                == sorted(str(x).upper() for x in (dv or [])))
    return cv == dv


def diff_options(existing: dict, desired: dict) -> list[dict]:
    diffs = []
    existing = existing or {}
    for key, des in desired.items():
        cur = existing.get(key)
        if cur is None or not _opt_equal(key, cur, des):
            diffs.append({"option": key, "current": cur, "desired": des})
    return diffs


def verify_options(options: dict, applied: dict) -> list[dict]:
    return diff_options(options, applied)


def merge_options(existing: dict | None, desired: dict) -> dict:
    merged = dict(existing or {})
    # sni и brotli_compression не передаём (API требует text/html для brotli;
    # sni без custom_hostname может быть отклонён).
    for skip in ("sni", "brotli_compression"):
        merged.pop(skip, None)
    if "hostHeader" in desired or "hostHeader" in merged:
        # Gcore: hostHeader и forward_host_header взаимоисключающие (иначе 400).
        merged["forward_host_header"] = None
    merged.update(desired)
    return merged


def _same_id(a, b) -> bool:
    if a is None or b is None:
        return False
    if isinstance(a, dict):
        a = a.get("id")
    if isinstance(b, dict):
        b = b.get("id")
    return str(a) == str(b)


# ── Orchestrator helpers ───────────────────────────────────────────

def _confirm(confirm, payload: dict) -> bool:
    if confirm is None:
        return False
    try:
        return bool(confirm(payload))
    except Exception:
        return False


def _require_confirm(confirm, payload: dict) -> None:
    if confirm is None:
        raise GcoreError(
            "Требуется подтверждение изменения настроек Gcore: "
            + json.dumps(payload, ensure_ascii=False))
    if not _confirm(confirm, payload):
        raise GcoreError("Изменение настроек Gcore отклонено пользователем")


def _extract_id(obj):
    if isinstance(obj, dict):
        for key in ("id", "resource_id", "group_id", "sslData"):
            val = obj.get(key)
            if val is not None and not isinstance(val, (dict, list)):
                return val
            if isinstance(val, dict):
                return _extract_id(val)
    elif obj is not None:
        return obj
    return None


def _group_id_from_resource(resource: dict) -> str | None:
    val = resource.get("originGroup")
    if val is None:
        val = resource.get("origin_group")
    return _extract_id(val)


def _source_host(src: str) -> str:
    if not src:
        return ""
    if src.startswith("[") and "]" in src:
        return src[1:src.index("]")]
    if src.count(":") == 1:
        host, _port = src.rsplit(":", 1)
        if _port.isdigit():
            return host
    return src


def _ensure_group_sources(client: GcoreClient, group: dict, server_ip: str,
                          confirm, progress) -> dict:
    expected = f"{server_ip}:443"
    sources = group.get("sources") or []
    if len(sources) == 1 and isinstance(sources[0], dict):
        src = str(sources[0].get("source", ""))
        enabled = bool(sources[0].get("enabled", True))
        if src == expected and enabled:
            return group
        if enabled and _source_host(src) == server_ip:
            _emit(progress, f"origin group source {src!r} → {expected!r}")
            client.update_origin_group(group.get("id"),
                                       [{"source": expected, "enabled": True}])
            group["sources"] = [{"source": expected, "enabled": True}]
            return group
    diff_payload = {
        "type": "origin_sources",
        "current": sources,
        "desired": [{"source": expected, "enabled": True}],
    }
    _require_confirm(confirm, diff_payload)
    client.update_origin_group(group.get("id"),
                               [{"source": expected, "enabled": True}])
    group["sources"] = [{"source": expected, "enabled": True}]
    return group


def _fetch_origin_group(client: GcoreClient, group_id):
    """GET origin group; 404 → None, прочие ошибки пробрасываются."""
    try:
        return client.get_origin_group(group_id)
    except GcoreError as exc:
        if exc.status == 404:
            return None
        raise


def ensure_origin_group(client: GcoreClient, domain: str, server_ip: str,
                        existing_group: dict | None = None,
                        confirm=None, progress=None) -> dict:
    expected = f"{server_ip}:443"
    if existing_group and existing_group.get("id") is not None:
        group = existing_group
        if "sources" not in group:
            fetched = _fetch_origin_group(client, group["id"])
            if fetched and isinstance(fetched, dict):
                fetched.setdefault("id", group["id"])
                group = fetched
            else:
                group = None
        if group is not None and "sources" in group:
            return _ensure_group_sources(client, group, server_ip, confirm,
                                         progress)
    name = f"vwn-{domain}"
    rows = client.list_origin_groups(name=name)
    if rows:
        group = rows[0]
        if "sources" not in group:
            fetched = _fetch_origin_group(client, group.get("id"))
            if not fetched:
                rows = []
                group = None
            else:
                group = fetched
        if group is not None:
            return _ensure_group_sources(client, group, server_ip, confirm,
                                         progress)
    _emit(progress, f"Создание origin group {name} ({expected})")
    created = client.create_origin_group(name, expected)
    if not isinstance(created, dict) or created.get("id") is None:
        raise GcoreError("Gcore не вернул id origin group")
    return created


def _resource_top_diffs(resource: dict, group_id, server_ip: str) -> dict:
    diffs: dict = {}
    if str(resource.get("originProtocol", "")).upper() != "HTTPS":
        diffs["originProtocol"] = "HTTPS"
    if resource.get("proxy_ssl_enabled") is True:
        diffs["proxy_ssl_enabled"] = False
    if group_id is not None and not _same_id(
            _group_id_from_resource(resource), group_id):
        diffs["originGroup"] = group_id
    if resource.get("active") is False:
        diffs["active"] = True
    return diffs


def ensure_resource(client: GcoreClient, state: dict, domain: str,
                    server_ip: str, confirm=None, progress=None) -> dict:
    existing = None
    rid_state = state.get("resource_id")
    if rid_state is not None:
        try:
            existing = client.get_resource(rid_state)
        except GcoreError as exc:
            if exc.status == 404:
                existing = None
            else:
                raise
        if existing and str(existing.get("cname", "")).lower() != domain.lower():
            existing = None
    if existing is None:
        rows = client.list_resources(cname=domain)
        existing = rows[0] if rows else None
    state["resource_exists"] = existing is not None

    existing_group = None
    if existing:
        og_id = _group_id_from_resource(existing)
        if og_id is not None:
            existing_group = _fetch_origin_group(client, og_id)
            if existing_group is not None:
                existing_group.setdefault("id", og_id)

    group = ensure_origin_group(client, domain, server_ip,
                                existing_group=existing_group,
                                confirm=confirm, progress=progress)
    group_id = group.get("id") if isinstance(group, dict) else None
    if group_id is None:
        raise GcoreError("Не удалось получить id origin group")
    if existing_group is not None and existing:
        existing = dict(existing)
        existing["originGroup"] = {"id": existing_group.get("id")}

    if existing:
        rid = existing.get("id") or state.get("resource_id")
        state["resource_id"] = rid
        state["origin_group_id"] = group_id
        save_state(state)
        diffs = _resource_top_diffs(existing, group_id, server_ip)
        if diffs:
            _require_confirm(confirm, {
                "type": "resource_top", "resource_id": rid,
                "diff": diffs})
            client.patch_resource(rid, diffs)
            _emit(progress, f"resource {rid}: обновлены {sorted(diffs)}")
        resource = client.get_resource(rid) or existing
        state["resource_id"] = rid
        save_state(state)
        return resource

    payload = {
        "cname": domain,
        "originGroup": group_id,
        "originProtocol": "HTTPS",
        "active": True,
        "name": f"vwn-{domain}",
        "sslEnabled": False,
        "proxy_ssl_enabled": False,
        "options": desired_options(domain),
    }
    _emit(progress, f"Создание resource {domain}")
    try:
        created = client.create_resource(payload)
    except GcoreError as exc:
        if exc.status != 400:
            raise
        payload.pop("options", None)
        created = client.create_resource(payload)
    rid = _extract_id(created)
    if not rid:
        rows = client.list_resources(cname=domain)
        if not rows:
            raise GcoreError("Не удалось получить id созданного resource")
        rid = rows[0].get("id")
    state["resource_id"] = rid
    state["origin_group_id"] = group_id
    save_state(state)
    resource = client.get_resource(rid)
    return resource if resource else {**payload, "id": rid}


def wait_resource_ready(client: GcoreClient, rid, max_polls: int = 30,
                        interval: float = 5.0, sleep_fn=time.sleep,
                        progress=None) -> dict:
    res: dict = {}
    for i in range(max_polls):
        res = client.get_resource(rid)
        status = str(res.get("status", "")).lower()
        if status in ("active", "processed") or not status:
            return res
        if status in ("deleted", "failed"):
            raise GcoreError(f"Resource {rid} в статусе {status}")
        if i < max_polls - 1:
            if interval:
                sleep_fn(interval)
    return res


def ensure_options(client: GcoreClient, state: dict, rid, domain: str,
                   pre_existing: bool = False, confirm=None,
                   progress=None) -> dict:
    res = client.get_resource(rid)
    existing = res.get("options") or {}
    desired = desired_options(domain, DEFAULT_READ_TIMEOUT)
    diffs = diff_options(existing, desired)
    if diffs and pre_existing:
        _require_confirm(confirm, {"type": "options", "diff": diffs})
    applied = desired
    merged = merge_options(existing, desired)
    try:
        client.patch_resource(rid, {
            "originProtocol": "HTTPS", "options": merged})
    except GcoreError as exc:
        if exc.status != 400:
            raise
        _emit(progress,
              f"options PATCH 400 ({exc.message}); fallback на критичные/30s")
        applied = desired_options(domain, FALLBACK_READ_TIMEOUT, critical=True)
        merged = merge_options(existing, applied)
        client.patch_resource(rid, {
            "originProtocol": "HTTPS", "options": merged})
    res2 = client.get_resource(rid)
    opts2 = res2.get("options") or {}
    mismatches = verify_options(opts2, applied)
    if mismatches:
        raise GcoreError(
            "Gcore options не применились (read-back): "
            + ", ".join(m["option"] for m in mismatches))
    sni = opts2.get("sni") if isinstance(opts2, dict) else None
    if (isinstance(sni, dict) and sni.get("enabled")
            and str(sni.get("sni_type", "")).lower() != "dynamic"):
        if pre_existing:
            _require_confirm(confirm, {
                "type": "options",
                "diff": [{
                    "option": "sni", "current": sni,
                    "desired": {"enabled": True, "sni_type": "dynamic",
                                "custom_hostname": ""},
                }],
            })
        _emit(progress, "sni не dynamic — PATCH dynamic SNI")
        patched = merge_options(opts2, {})
        patched["sni"] = {"enabled": True, "sni_type": "dynamic",
                          "custom_hostname": ""}
        client.patch_resource(rid, {
            "originProtocol": "HTTPS", "options": patched})
        res2 = client.get_resource(rid)
        opts3 = res2.get("options") or {}
        sni3 = opts3.get("sni") if isinstance(opts3, dict) else None
        if not isinstance(sni3, dict) or str(
                sni3.get("sni_type", "")).lower() != "dynamic":
            raise GcoreError("Gcore: sni не стал dynamic после PATCH")
        mismatches = verify_options(opts3, applied)
        if mismatches:
            raise GcoreError(
                "Gcore options не применились после dynamic SNI (read-back): "
                + ", ".join(m["option"] for m in mismatches))
    state.setdefault("options", {})
    state["options"] = {k: v.get("value") for k, v in applied.items()}
    save_state(state)
    _emit(progress, "options применены и проверены")
    return res2


def _check_dns(domain: str, target: str | None = None) -> bool:
    from vwn.modules import cdn_dns
    return cdn_dns.check_public_dns(domain, target)


def ensure_dns(client: GcoreClient, state: dict, domain: str, target: str,
               dns_mode: str = "gcore", confirm=None, progress=None,
               dns_client=None, check_dns=None, verify_dns: bool = True) -> dict:
    from vwn.modules import cdn_dns
    dns_state = state.setdefault("dns", {})
    if dns_mode == "manual":
        prev_mode = dns_state.get("mode")
        prev_status = dns_state.get("status")
        was_pending = prev_mode == "manual" and prev_status == "pending"
        was_applied_other = prev_status == "applied"
        dns_state["mode"] = "manual"
        dns_state["target"] = target
        if dns_state.get("status") != "applied" or (
                prev_mode not in (None, "manual")):
            if not was_pending and not was_applied_other:
                dns_state["status"] = "pending"
                save_state(state)
                return {
                    "paused": True, "stage": "dns_manual",
                    "message": cdn_dns.manual_instructions(domain, target),
                }
            checker = check_dns or _check_dns
            verified = True
            if verify_dns:
                verified = bool(checker(domain, target))
            if not verified:
                dns_state["status"] = "pending"
                save_state(state)
                return {
                    "paused": True, "stage": "dns_manual",
                    "message": "DNS-запись ещё не видна публично; "
                               + cdn_dns.manual_instructions(domain, target),
                }
            dns_state["status"] = "applied"
            save_state(state)
            return {"paused": False}
        return {"paused": False}

    if dns_client is None:
        dns_client = cdn_dns.GcoreDnsClient(api=client)
    zone = dns_state.get("zone")
    if not zone:
        try:
            zone = dns_client.find_zone(domain)
        except Exception as exc:
            raise GcoreError(
                f"Не удалось найти DNS-зону Gcore для {domain}: {exc}") from exc
        dns_state["zone"] = zone
        save_state(state)
    dns_state["mode"] = "gcore"
    dns_state["zone"] = zone
    dns_state["rrset"] = domain
    dns_state["target"] = target
    if dns_record_type(dns_state) == "a" or dns_state.get("auto_pin") is False:
        # Resume/rollback: не перезаписываем A/CNAME старым CNAME.
        save_state(state)
        _emit(progress,
              f"DNS {domain}: оставляем {dns_record_type(dns_state).upper()} "
              "(без перезаписи CNAME)")
        return {"paused": False}

    snapshot = None
    has_snapshot = "previous_records" in dns_state
    if has_snapshot:
        snapshot = cdn_dns.filter_snapshot(
            dns_state.get("previous_records") or [], target)
        dns_state["previous_records"] = snapshot

    def _on_snapshot(snap):
        dns_state["previous_records"] = cdn_dns.filter_snapshot(snap, target)
        save_state(state)

    conflict_cb = None
    if confirm is not None:
        def conflict_cb(records):
            return _confirm(confirm, {
                "type": "dns_delete_a_aaaa", "domain": domain,
                "records": records})
    else:
        conflict_cb = None
    try:
        result = cdn_dns.apply_cname(
            dns_client, zone, domain, target,
            confirm_delete=conflict_cb, snapshot=snapshot,
            on_snapshot=_on_snapshot)
    except Exception as exc:
        if isinstance(exc, GcoreError):
            raise
        raise GcoreError(str(exc)) from exc
    dns_state["mode"] = "gcore"
    dns_state["zone"] = zone
    dns_state["rrset"] = domain
    dns_state["target"] = target
    dns_state["record_type"] = "cname"
    if "auto_pin" not in dns_state:
        dns_state["auto_pin"] = True
    if not has_snapshot:
        dns_state["previous_records"] = result.get("snapshot", [])
    dns_state["warnings"] = result.get("warnings", [])
    dns_state["status"] = "applied"
    save_state(state)
    _emit(progress, f"DNS CNAME {domain} → {target} применён")
    if verify_dns:
        checker = check_dns or _check_dns
        if not checker(domain, target):
            dns_state["status"] = "pending_verify"
            save_state(state)
            return {
                "paused": True, "stage": "dns_verify",
                "message": f"DNS для {domain} пока не подтверждён (dig)",
            }
        dns_state["status"] = "applied"
        save_state(state)
    return {"paused": False}


def ensure_https_redirect(client: GcoreClient, state: dict, rid,
                          progress=None) -> None:
    """Включить redirect_http_to_https после появления SSL на ресурсе."""
    desired = {"redirect_http_to_https": {"enabled": True, "value": True}}
    try:
        res = client.get_resource(rid)
        if res.get("sslEnabled") is not True:
            return
        existing = res.get("options") or {}
        if not diff_options(existing, desired):
            return
        merged = merge_options(existing, desired)
        client.patch_resource(rid, {"options": merged})
        out = client.get_resource(rid)
        got = out.get("options") or {}
        if diff_options(got, desired):
            raise GcoreError("redirect_http_to_https не применился (read-back)")
        state.setdefault("options", {})["redirect_http_to_https"] = True
        save_state(state)
        _emit(progress, "redirect HTTP → HTTPS включён")
    except GcoreError as exc:
        _logger.warning("не удалось включить redirect_http_to_https: %s", exc)


def _check_dns_a(domain: str, ip: str) -> bool:
    from vwn.modules import cdn_dns
    return cdn_dns.check_public_a(domain, ip)


def _dns_sync_guard(state: dict, ip: str,
                    allow_migration: bool = False) -> tuple[bool, str]:
    from vwn.modules import cdn as _cdn
    if _cdn.provider() != "gcore":
        return False, "CDN_PROVIDER != gcore"
    dns = state.get("dns") or {}
    if dns.get("mode") != "gcore":
        return False, "dns.mode != gcore"
    domain = str(state.get("domain")
                 or config.vwn_conf_get("GCORE_DOMAIN") or "").strip()
    main = str(config.vwn_conf_get("DOMAIN") or "").strip().lower()
    if not domain:
        return False, "домен не задан"
    if main and domain.lower() == main:
        return False, "GCORE_DOMAIN совпадает с DOMAIN"
    try:
        ipaddress.IPv4Address(str(ip or "").strip())
    except ValueError:
        return False, f"некорректный IPv4 {ip!r}"
    if dns.get("auto_pin") is False:
        return False, "auto_pin=false"
    if not allow_migration and dns_record_type(dns) != "a":
        return False, "record_type != a"
    if not dns_target(state):
        return False, "нет CNAME target для rollback"
    return True, ""


def sync_apex_a(ip: str, *, state: dict | None = None,
                domain: str | None = None, client: GcoreClient | None = None,
                dns_client=None, token: str | None = None,
                confirm=None, progress=None, verify_dns: bool = True,
                check_dns=None, allow_migration: bool = False,
                use_lock: bool = True,
                _state_from_disk: bool = False) -> dict:
    """Синхронизировать apex A с edge IP по guards (setup/apply_ip/watch)."""
    from vwn.modules import cdn_dns
    ip = str(ip or "").strip()
    if state is None:
        state = load_state()
        _state_from_disk = True
    ok, reason = _dns_sync_guard(state, ip, allow_migration)
    if not ok:
        return {"skipped": reason}
    domain_arg = domain
    if domain is None:
        domain = str(state.get("domain")
                     or config.vwn_conf_get("GCORE_DOMAIN") or "").strip()
    domain = str(domain or "").strip()
    lock = _DnsLock() if use_lock else contextlib.nullcontext()
    with lock:
        if _state_from_disk:
            fresh = load_state()
            state.clear()
            if fresh:
                state.update(fresh)
            if domain_arg is None:
                domain = str(state.get("domain")
                             or config.vwn_conf_get("GCORE_DOMAIN")
                             or "").strip()
        state_domain = str(state.get("domain")
                           or config.vwn_conf_get("GCORE_DOMAIN") or "").strip()
        if (domain_arg is not None and state_domain
                and domain_arg.strip().lower() != state_domain.lower()):
            return {"skipped": "домен не совпадает со state"}
        if not domain:
            domain = state_domain
        if not domain:
            return {"skipped": "домен не задан"}
        ok, reason = _dns_sync_guard(state, ip, allow_migration)
        if not ok:
            return {"skipped": reason}
        dns_state = state.setdefault("dns", {})
        target = dns_target(state)
        if dns_client is None:
            cl = client or GcoreClient(token=token)
            dns_client = cdn_dns.GcoreDnsClient(api=cl)
        zone = dns_state.get("zone")
        if not zone:
            zone = dns_client.find_zone(domain)
            dns_state["zone"] = zone
            save_state(state)
        managed_ip = dns_state.get("managed_ip")
        exclude_ip = managed_ip or ip
        has_snapshot = "previous_records" in dns_state
        snapshot = (cdn_dns.filter_snapshot(
            dns_state.get("previous_records") or [], target,
            managed_ip=exclude_ip) if has_snapshot else None)

        def _on_snapshot(snap):
            if not has_snapshot:
                dns_state["previous_records"] = cdn_dns.filter_snapshot(
                    snap, target, managed_ip=exclude_ip)
                save_state(state)

        conflict_cb = None
        if confirm is not None:
            def conflict_cb(records):
                return _confirm(confirm, {
                    "type": "dns_sync_a", "domain": domain,
                    "ip": ip, "records": records})
        try:
            result = cdn_dns.apply_a(
                dns_client, zone, domain, ip, target=target,
                managed_ip=managed_ip, confirm_delete=conflict_cb,
                snapshot=snapshot, on_snapshot=_on_snapshot)
        except Exception as exc:
            dns_state["last_error"] = str(exc)
            if dns_state.get("status") == "applied":
                dns_state["status"] = "pending"
            save_state(state)
            raise
        dns_state["mode"] = "gcore"
        dns_state["zone"] = zone
        dns_state["rrset"] = domain
        dns_state["record_type"] = "a"
        dns_state["managed_ip"] = ip
        dns_state["target"] = target
        dns_state["auto_pin"] = True
        dns_state["warnings"] = result.get("warnings", [])
        dns_state["status"] = "applied"
        dns_state.pop("last_error", None)
        save_state(state)
        _emit(progress, f"DNS A {domain} → {ip} применён")
    verified = True
    if verify_dns:
        checker = check_dns or _check_dns_a
        try:
            verified = bool(checker(domain, ip))
        except Exception:
            verified = False
        if not verified:
            dns_state["status"] = "pending_verify"
            save_state(state)
    return {"applied": True, "verified": verified, "ip": ip,
            "record_type": "a"}

def sync_dns_for_ip(ip: str, *, state: dict | None = None,
                    domain: str | None = None, client=None, dns_client=None,
                    token=None, confirm=None, progress=None,
                    verify_dns: bool = True, check_dns=None,
                    allow_migration: bool = False,
                    best_effort: bool = True, use_lock: bool = True) -> bool:
    """Guards + best-effort reconcile DNS для apply_ip/watch."""
    state_from_disk = state is None
    if state is None:
        state = load_state()
    ok, reason = _dns_sync_guard(state, ip, allow_migration)
    if not ok:
        _logger.debug("Gcore DNS sync пропущен (%s): %s", ip, reason)
        return False
    try:
        res = sync_apex_a(
            ip, state=state, domain=domain, client=client,
            dns_client=dns_client, token=token, confirm=confirm,
            progress=progress, verify_dns=verify_dns, check_dns=check_dns,
            allow_migration=allow_migration, use_lock=use_lock,
            _state_from_disk=state_from_disk)
        return bool(res.get("applied"))
    except Exception as exc:
        if "уже выполняется" in str(exc):
            _logger.debug("Gcore DNS sync %s отложен: %s", ip, exc)
            return False
        if not best_effort:
            raise
        _logger.warning("Gcore DNS sync %s не выполнен: %s", ip, exc)
        dns_state = state.setdefault("dns", {})
        dns_state["last_error"] = str(exc)
        if dns_state.get("status") == "applied":
            dns_state["status"] = "pending"
        try:
            save_state(state)
        except Exception:
            _logger.debug("не удалось сохранить state после DNS sync",
                          exc_info=True)
        return False


def rollback_to_cname(domain: str | None = None, *,
                      token: str | None = None,
                      client: GcoreClient | None = None, dns_client=None,
                      confirm=None, progress=None,
                      verify_dns: bool = True, check_dns=None) -> dict:
    state = load_state()
    dom = domain or state.get("domain") or config.vwn_conf_get(
        "GCORE_DOMAIN") or ""
    if not dom:
        raise GcoreError("Нет домена для отката DNS (GCORE_DOMAIN/state пусты)")
    with _Lock():
        state = load_state()
        dom = domain or state.get("domain") or dom
        return _rollback_to_cname_locked(
            dom, state, client=client, dns_client=dns_client, token=token,
            confirm=confirm, progress=progress, verify_dns=verify_dns,
            check_dns=check_dns, _state_from_disk=True)


def _rollback_to_cname_locked(dom: str, state: dict, *,
                              client: GcoreClient | None = None,
                              dns_client=None, token: str | None = None,
                              confirm=None, progress=None,
                              verify_dns: bool = True,
                              check_dns=None,
                              _state_from_disk: bool = False) -> dict:
    with _DnsLock():
        if _state_from_disk:
            fresh = load_state()
            if fresh:
                state = fresh
        return _rollback_to_cname_impl(
            dom, state, client=client, dns_client=dns_client, token=token,
            confirm=confirm, progress=progress, verify_dns=verify_dns,
            check_dns=check_dns)


def _rollback_to_cname_impl(dom: str, state: dict, *,
                            client: GcoreClient | None = None,
                            dns_client=None, token: str | None = None,
                            confirm=None, progress=None,
                            verify_dns: bool = True,
                            check_dns=None) -> dict:
    from vwn.modules import cdn_dns
    state_dom = str(state.get("domain") or "").strip()
    if state_dom and dom.strip().lower() != state_dom.lower():
        raise GcoreError(
            f"state относится к другому домену: {state_dom!r}"
            f" (ожидается {dom!r})")
    dns_state = state.get("dns") or {}
    if dns_state.get("mode") != "gcore":
        raise GcoreError("DNS не в режиме gcore — откат на CNAME не требуется")
    zone = dns_state.get("zone")
    if not zone:
        raise GcoreError("В state нет DNS-зоны для отката")
    target = dns_target(state)
    if not target:
        raise GcoreError("В state нет target CNAME для отката")
    cl = client
    if dns_client is None:
        cl = cl or GcoreClient(token=token)
        dns_client = cdn_dns.GcoreDnsClient(api=cl)
    else:
        cl = cl or getattr(dns_client, "api", None)
    conflict_cb = None
    if confirm is not None:
        def conflict_cb(records):
            return _confirm(confirm, {
                "type": "dns_rollback_cname", "domain": dom,
                "target": target, "records": records})
    try:
        result = cdn_dns.rollback_to_cname(
            dns_client, zone, dom, target,
            managed_ip=dns_state.get("managed_ip"),
            confirm_delete=conflict_cb)
    except Exception as exc:
        if isinstance(exc, GcoreError):
            raise
        raise GcoreError(str(exc)) from exc
    dns_state["mode"] = "gcore"
    dns_state["zone"] = zone
    dns_state["rrset"] = dom
    dns_state["record_type"] = "cname"
    dns_state["auto_pin"] = False
    dns_state["managed_ip"] = None
    dns_state["target"] = target
    dns_state["warnings"] = result.get("warnings", [])
    dns_state["status"] = "applied"
    dns_state.pop("last_error", None)
    save_state(state)
    _emit(progress, f"DNS CNAME {dom} → {target} возвращён (rollback)")
    verified = True
    if verify_dns:
        checker = check_dns or _check_dns
        try:
            verified = bool(checker(dom, target))
        except Exception:
            verified = False
        if not verified:
            dns_state["status"] = "pending_verify"
            save_state(state)
    return {"domain": dom, "target": target, "record_type": "cname",
            "managed_ip": None, "auto_pin": False, "verified": verified,
            "deleted": result.get("deleted", [])}


def _ssl_latest_status(resp) -> tuple[str, dict]:
    if not isinstance(resp, dict):
        return "", {}
    latest = resp.get("latest_status")
    if isinstance(latest, dict):
        return str(latest.get("status", "")).upper(), latest
    if isinstance(latest, str):
        return latest.upper(), {}
    return "", {}


def _parse_ssl_datetime(val):
    if isinstance(val, (int, float)):
        try:
            return datetime.datetime.fromtimestamp(
                float(val), datetime.timezone.utc)
        except (OverflowError, OSError, ValueError):
            return None
    text = str(val or "").strip()
    if not text:
        return None
    if text.isdigit():
        try:
            return datetime.datetime.fromtimestamp(
                int(text), datetime.timezone.utc)
        except (OverflowError, OSError, ValueError):
            return None
    iso = text.replace("Z", "+00:00")
    try:
        dt = datetime.datetime.fromisoformat(iso)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=datetime.timezone.utc)
        return dt
    except ValueError:
        pass
    for fmt in ("%Y-%m-%d %H:%M:%S", "%Y-%m-%d", "%b %d %H:%M:%S %Y %Z"):
        try:
            dt = datetime.datetime.strptime(text, fmt)
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=datetime.timezone.utc)
            return dt
        except ValueError:
            continue
    return None


def _domain_tokens(values) -> list[str]:
    out: list[str] = []
    def _add(item):
        if isinstance(item, dict):
            for key in ("name", "value", "dns_name", "domain"):
                if item.get(key):
                    _add(item[key])
            return
        if isinstance(item, (list, tuple)):
            for sub in item:
                _add(sub)
            return
        if not isinstance(item, str):
            return
        for token in re.split(r"[^a-z0-9.*_-]+", item.lower()):
            token = token.strip(".-")
            if token and "." in token:
                out.append(token)
    _add(values)
    return out


def _name_covers_domain(names: list[str], domain: str) -> bool:
    want = domain.strip().rstrip(".").lower()
    for name in names:
        name = name.strip().rstrip(".").lower()
        if name == want:
            return True
        if name.startswith("*."):
            suffix = name[1:]
            if want.endswith(suffix) and want.count(".") == name.count("."):
                return True
    return False


def _le_data_valid_for_domain(data, domain: str) -> bool:
    if not isinstance(data, dict):
        return False
    auto = data.get("automated")
    if auto is not True and str(auto).strip().lower() != "true":
        return False
    raw_names = []
    for key in ("cert_subject_cn", "subject_cn", "common_name", "cn",
                "cert_subject", "subject", "domain", "certificate_domain"):
        if data.get(key) is not None:
            raw_names.append(data.get(key))
    for key in ("cert_subject_alternative_names", "subject_alt_names",
                "cert_subject_alt", "cert_subject_alt_names",
                "sans", "san", "cert_sans", "dns_names", "alt_names",
                "domains", "certificate_sans"):
        if data.get(key) is not None:
            raw_names.append(data.get(key))
    tokens = _domain_tokens(raw_names)
    if not _name_covers_domain(tokens, domain):
        return False
    valid_raw = None
    for key in ("validity_not_after", "valid_not_after", "valid_to",
                "valid_until", "not_after", "notafter", "expires_at",
                "expire_at", "validity_to", "validity_end"):
        if data.get(key) is not None:
            valid_raw = data.get(key)
            break
    if valid_raw is None:
        return False
    dt = _parse_ssl_datetime(valid_raw)
    if dt is None:
        return False
    return dt > datetime.datetime.now(datetime.timezone.utc)


def _status_signature(latest, resp) -> str:
    if isinstance(latest, dict):
        parts = []
        for key in ("id", "status_id", "attempt", "created", "created_at",
                    "updated_at", "updated", "started_at"):
            if latest.get(key) is not None:
                parts.append(f"{key}={latest[key]}")
        if parts:
            return "|".join(parts)
        return json.dumps(latest, sort_keys=True, ensure_ascii=False)
    if isinstance(resp, dict) and resp:
        return json.dumps(resp, sort_keys=True, ensure_ascii=False)
    return str(latest)


def _sleep(seconds: float, sleep_fn) -> None:
    if seconds and seconds > 0:
        sleep_fn(seconds)


def ensure_le_cert(client: GcoreClient, state: dict, domain: str, rid,
                   progress=None, sleep_fn=time.sleep,
                   poll_interval: float = 5.0, max_polls: int = 24,
                   max_force_retries: int = MAX_FORCE_RETRIES) -> dict:
    ssl_state = state.setdefault("ssl", {})
    res = client.get_resource(rid)

    if ssl_state.get("mode") == "custom":
        cid = _extract_id(ssl_state.get("custom_id"))
        if (cid is not None and res.get("sslEnabled") is True
                and _same_id(res.get("sslData"), cid)):
            ssl_state["status"] = "active"
            save_state(state)
            return {"paused": False}
        return {"paused": True, "stage": "ssl_custom",
                "message": "Ожидается custom-сертификат"}

    cert_id = ssl_state.get("le_id")
    if (ssl_state.get("status") == "active" and cert_id
            and res.get("sslEnabled") is True
            and _same_id(res.get("sslData"), cert_id)):
        ssl_state["mode"] = "le"
        save_state(state)
        return {"paused": False}

    if not cert_id:
        existing_ssl_id = _extract_id(res.get("sslData"))
        if res.get("sslEnabled") is True and existing_ssl_id is not None:
            data = None
            try:
                data = client.get_ssl_data(existing_ssl_id)
            except GcoreError:
                data = None
            if _le_data_valid_for_domain(data, domain):
                ssl_state.update({
                    "mode": "le", "le_id": existing_ssl_id,
                    "status": "active", "prevalidated": True,
                })
                save_state(state)
                _emit(progress,
                      f"Переиспользован активный LE-сертификат id={existing_ssl_id}")
                return {"paused": False}
        try:
            resp = client.create_le_ssl(f"vwn-{domain}-le")
            cert_id = _extract_id(resp)
        except GcoreError as exc:
            msg = str(exc).lower()
            if exc.status == 400 and ("already" in msg or "attached" in msg):
                cert_id = _extract_id(res.get("sslData"))
            else:
                raise
        if not cert_id:
            raise GcoreError("Не удалось создать LE-сертификат в Gcore")
        ssl_state["mode"] = "le"
        ssl_state["le_id"] = cert_id
        ssl_state["status"] = "created"
        ssl_state.pop("prevalidated", None)
        ssl_state.pop("error", None)
        ssl_state["force_retries"] = 0
        save_state(state)
        _emit(progress, f"LE-сертификат создан: id={cert_id}")

    if not ssl_state.get("prevalidated"):
        prevalidate_warned = False
        for attempt in range(5):
            try:
                client.prevalidate_le(rid)
                break
            except GcoreError as exc:
                if exc.status == 429 and attempt < 4:
                    ra = exc.retry_after if exc.retry_after is not None else 1.0
                    _sleep(ra, sleep_fn)
                    continue
                if exc.status in (400, 429):
                    # Gcore: failed pre-check не блокирует выпуск; статус
                    # покажет ValidationIssue, а attach запустит попытку.
                    prevalidate_warned = True
                    _emit(progress,
                          f"LE pre-validate: {exc.message} (продолжаем выпуск)")
                    break
                raise
        ssl_state["prevalidated"] = True
        save_state(state)
        if not prevalidate_warned:
            _emit(progress, "LE pre-validate OK")

    if not (res.get("sslEnabled") is True
            and _same_id(res.get("sslData"), cert_id)):
        for attempt in range(4):
            try:
                client.attach_le_cert(rid, cert_id)
                break
            except GcoreError as exc:
                if exc.status == 429 and attempt < 3:
                    ra = exc.retry_after if exc.retry_after is not None else 1.0
                    _sleep(ra, sleep_fn)
                    continue
                raise
        ssl_state["status"] = "attached"
        save_state(state)
        _emit(progress, "LE-сертификат привязан к resource")

    force_retries = int(ssl_state.get("force_retries") or 0)
    last_state = ""
    last_err = ""
    last_failed_sig = None
    for i in range(max_polls):
        pending = False
        resp = None
        try:
            resp = client.get_ssl_status(cert_id)
        except GcoreError as exc:
            if exc.status == 400:
                pending = True
            elif exc.status == 429:
                ra = exc.retry_after if exc.retry_after is not None else 1.0
                _sleep(ra, sleep_fn)
                continue
            else:
                raise
        if not pending:
            status, latest = _ssl_latest_status(resp)
            last_state = status
            if status == "DONE":
                out = client.get_resource(rid)
                if (out.get("sslEnabled") is True
                        and _same_id(out.get("sslData"), cert_id)):
                    ssl_state["mode"] = "le"
                    ssl_state["status"] = "active"
                    save_state(state)
                    _emit(progress, "LE-сертификат активен")
                    return {"paused": False}
            elif status in ("FAILED", "CANCELLED", "FORBIDDEN"):
                last_err = str(latest.get("error") or latest.get("details")
                               or status)
                terminal = (isinstance(resp, dict)
                            and bool(resp.get("finished")))
                sig = _status_signature(latest, resp)
                if terminal:
                    ssl_state["status"] = "failed"
                    ssl_state["error"] = last_err
                    save_state(state)
                    raise GcoreError(
                        f"LE-сертификат не выпущен ({last_state}): {last_err}")
                if last_failed_sig is not None and sig == last_failed_sig:
                    pass  # тот же старый FAILED после force-retry — ждём
                elif force_retries < max_force_retries:
                    try:
                        client.force_retry_ssl(cert_id)
                    except GcoreError as exc:
                        if exc.status == 400:
                            last_failed_sig = sig
                            _emit(progress,
                                  "LE force-retry недоступен (400): "
                                  f"{exc.message}; ждём")
                            if i < max_polls - 1:
                                _sleep(poll_interval, sleep_fn)
                            continue
                        if exc.status == 429:
                            force_retries = max_force_retries
                            ssl_state["force_retries"] = force_retries
                            last_failed_sig = sig
                            save_state(state)
                            _emit(progress,
                                  "LE force-retry лимит Gcore (429): "
                                  f"{exc.message}; ждём")
                            if i < max_polls - 1:
                                _sleep(poll_interval, sleep_fn)
                            continue
                        raise
                    force_retries += 1
                    ssl_state["force_retries"] = force_retries
                    save_state(state)
                    last_failed_sig = sig
                    _emit(progress,
                          f"LE статус {status}; force-retry {force_retries}")
                    _sleep(poll_interval, sleep_fn)
                    continue
                else:
                    ssl_state["status"] = "failed"
                    ssl_state["error"] = last_err
                    save_state(state)
                    raise GcoreError(
                        f"LE-сертификат не выпущен ({last_state}): {last_err}")
        if i < max_polls - 1:
            _sleep(poll_interval, sleep_fn)
    ssl_state["status"] = "pending"
    save_state(state)
    return {"paused": True, "stage": "ssl_pending",
            "message": f"LE-сертификат ещё в процессе (status={last_state or 'pending'})"}


def ensure_custom_cert(client: GcoreClient, state: dict, domain: str, rid,
                       cert_pem: str, key_pem: str, progress=None) -> dict:
    ssl_state = state.setdefault("ssl", {})
    cert_id = _extract_id(ssl_state.get("custom_id"))
    res = client.get_resource(rid)
    if (cert_id is not None and res.get("sslEnabled") is True
            and _same_id(res.get("sslData"), cert_id)):
        ssl_state["mode"] = "custom"
        ssl_state["status"] = "active"
        ssl_state.pop("le_id", None)
        ssl_state.pop("prevalidated", None)
        ssl_state.pop("error", None)
        ssl_state["force_retries"] = 0
        save_state(state)
        return {"paused": False}
    if cert_id is None:
        if not cert_pem or not key_pem:
            raise GcoreError("Нет custom-сертификата (cert/key) для привязки")
        resp = client.create_custom_ssl(
            f"vwn-{domain}-custom", cert_pem, key_pem)
        cert_id = _extract_id(resp)
        if cert_id is None:
            raise GcoreError("Не удалось загрузить custom-сертификат в Gcore")
        ssl_state["mode"] = "custom"
        ssl_state["custom_id"] = cert_id
        ssl_state["status"] = "uploaded"
        save_state(state)
        _emit(progress, f"Custom-сертификат загружен: id={cert_id}")
    if not (res.get("sslEnabled") is True
            and _same_id(res.get("sslData"), cert_id)):
        client.patch_resource(rid, {"sslData": cert_id, "sslEnabled": True})
    out = client.get_resource(rid)
    if not (out.get("sslEnabled") is True
            and _same_id(out.get("sslData"), cert_id)):
        raise GcoreError("Custom-сертификат не привязался к resource")
    ssl_state["mode"] = "custom"
    ssl_state["status"] = "active"
    ssl_state.pop("le_id", None)
    ssl_state.pop("prevalidated", None)
    ssl_state.pop("error", None)
    ssl_state["force_retries"] = 0
    save_state(state)
    _emit(progress, "Custom-сертификат активен")
    return {"paused": False}


def _read_cert_pair(custom_cert) -> tuple[str, str]:
    if custom_cert is None:
        return "", ""
    if isinstance(custom_cert, (tuple, list)) and len(custom_cert) == 2:
        cert_path, key_path = custom_cert
        cert_path = os.fspath(cert_path)
        key_path = os.fspath(key_path)
        with open(cert_path, encoding="utf-8") as fh:
            cert_pem = fh.read()
        with open(key_path, encoding="utf-8") as fh:
            key_pem = fh.read()
        return cert_pem, key_pem
    if isinstance(custom_cert, dict):
        return str(custom_cert.get("cert", "")), str(custom_cert.get("key", ""))
    raise ValueError("custom_cert: ожидается (cert_path, key_path)")


def _activate_gcore(domain: str, progress=None, scan: bool = True) -> str:
    from vwn.modules import cdn
    _emit(progress, "Загрузка списка Gcore edge IP")
    cdn.gcore_ips(refresh=True)
    if scan:
        _emit(progress, "Сканирование Gcore IP")
        cdn.scan(foreground=True, provider_name="gcore")
    ip = cdn.find_best_for_domain("auto_scan", domain, prov="gcore")
    if not ip:
        raise GcoreError("Не найден рабочий Gcore edge IP для домена")
    try:
        ipaddress.ip_address(ip)
    except ValueError as exc:
        raise GcoreError(f"Некорректный Gcore edge IP {ip!r}: {exc}") from exc
    old_host = ""
    try:
        old_host = Path(cdn._connect_host_file()).read_text().strip()
    except OSError:
        old_host = ""
    old_provider = cdn.provider()
    try:
        cdn.set_provider("gcore")
        if not cdn.apply_ip(ip):
            raise GcoreError(f"Не удалось применить Gcore IP {ip}")
        cdn.set_mode("auto_scan")
    except Exception:
        if old_provider != "gcore":
            try:
                cdn.set_provider(old_provider)
                if old_host and not cdn.apply_ip(old_host):
                    _logger.warning(
                        "не удалось восстановить connect_host %s после отката",
                        old_host)
            except Exception as exc:
                _logger.warning(
                    "не удалось откатить CDN-провайдера на %s: %s",
                    old_provider, exc)
        raise
    return ip


def _check_ns(domain: str):
    from vwn.modules import cdn_dns
    return cdn_dns.check_public_ns(domain)


# ── Setup / resume / status ────────────────────────────────────────

def _service_status(me: dict) -> str:
    svc = me.get("service")
    if isinstance(svc, dict):
        return str(svc.get("status", "") or me.get("status", ""))
    return str(me.get("status", ""))


def setup(domain: str | None = None, *, token: str | None = None,
          server_ip: str | None = None, dns_mode: str = "gcore",
          custom_cert=None, activate: bool = True, confirm=None,
          progress=None, client: GcoreClient | None = None,
          dns_client=None, sleep_fn=time.sleep, poll_interval: float = 5.0,
          max_polls: int = 24, max_force_retries: int = MAX_FORCE_RETRIES,
          check_dns=None, scan: bool = True, retry_ssl: bool = False,
          verify_dns: bool = True) -> dict:
    if not domain:
        domain = config.vwn_conf_get("GCORE_DOMAIN") or ""
    try:
        domain = validate_domain(domain or "")
    except ValueError as exc:
        raise GcoreError(f"GCORE_DOMAIN={domain!r} некорректен: {exc}") from exc
    main_domain = (config.vwn_conf_get("DOMAIN") or "").strip().lower()
    if main_domain and domain.lower() == main_domain:
        _emit(progress,
              f"Внимание: GCORE_DOMAIN совпадает с DOMAIN ({domain}); "
              "DNS/основной домен придётся перепривязать вручную")
    server_ip = (server_ip or config.vwn_conf_get("SERVER_IP") or "").strip()
    if not server_ip:
        raise GcoreError("SERVER_IP не задан — выполните vwn install/rebuild")
    try:
        ipaddress.ip_address(server_ip)
    except ValueError as exc:
        raise GcoreError(f"SERVER_IP={server_ip!r} некорректен") from exc

    with _Lock():
        state = load_state()
        if (state.get("domain")
                and str(state.get("domain")).strip().lower()
                != domain.strip().lower()):
            raise GcoreError(
                f"state относится к другому домену: {state.get('domain')!r}"
                f" (ожидается {domain!r}); выполните teardown")
        cl = client or GcoreClient(token=token)
        _emit(progress, "Проверка токена и статуса CDN")
        me = cl.clients_me()
        svc_status = _service_status(me)
        if svc_status not in ("active", "trial"):
            raise GcoreError(
                f"Услуга Gcore CDN не активна (service.status={svc_status or '?'});"
                " активируйте CDN в панели Gcore (тариф/триал)")
        account_cname = (me.get("account_cname") or me.get("cname")
                         or me.get("cdn_cname") or "")
        if not account_cname:
            raise GcoreError("Gcore не вернул account_cname для CNAME")

        state["domain"] = domain
        state["server_ip"] = server_ip
        state["account_cname"] = account_cname
        if custom_cert is None:
            saved_cc = state.get("custom_cert")
            if (isinstance(saved_cc, dict) and saved_cc.get("cert")
                    and saved_cc.get("key")):
                custom_cert = (saved_cc["cert"], saved_cc["key"])
        elif isinstance(custom_cert, (tuple, list)) and len(custom_cert) == 2:
            try:
                state["custom_cert"] = {
                    "cert": os.fspath(custom_cert[0]),
                    "key": os.fspath(custom_cert[1]),
                }
            except TypeError:
                pass
        if retry_ssl:
            ssl_state = state.setdefault("ssl", {})
            ssl_state["mode"] = "le"
            ssl_state["status"] = "pending"
            ssl_state.pop("le_id", None)
            ssl_state.pop("prevalidated", None)
            ssl_state.pop("error", None)
            ssl_state["force_retries"] = 0
        save_state(state)

        if dns_mode == "gcore":
            try:
                ns_ok, ns_list = _check_ns(domain)
            except Exception as exc:
                ns_ok, ns_list = True, []
                _logger.warning("не удалось проверить NS домена %s: %s",
                                domain, exc)
            if not ns_ok:
                if ns_list:
                    msg = (f"NS домена {domain} ({', '.join(ns_list)}) "
                           "не указывают на Gcore (ожидаются ns1.gcorelabs.net"
                           "/ns2.gcdn.services)")
                else:
                    msg = (f"Не удалось проверить публичные NS домена {domain} "
                           "для Gcore DNS")
                _emit(progress, "Внимание: " + msg)
                state["ns_warning"] = msg
                save_state(state)

        # Существующий resource проверяем первым (переиспользуем его originGroup).
        state["stage"] = "origin_group"
        save_state(state)

        resource = ensure_resource(cl, state, domain, server_ip,
                                   confirm=confirm, progress=progress)
        pre_existing = bool(state.get("resource_exists"))
        rid = state.get("resource_id")

        state["stage"] = "resource_wait"
        save_state(state)
        wait_resource_ready(cl, rid, sleep_fn=sleep_fn,
                            interval=poll_interval, progress=progress)

        state["stage"] = "options"
        save_state(state)
        ensure_options(cl, state, rid, domain, pre_existing=pre_existing,
                       confirm=confirm, progress=progress)

        state["stage"] = "dns"
        save_state(state)
        dns_res = ensure_dns(
            cl, state, domain, account_cname, dns_mode=dns_mode,
            confirm=confirm, progress=progress, dns_client=dns_client,
            check_dns=check_dns, verify_dns=verify_dns)
        if dns_res.get("paused"):
            state["stage"] = dns_res.get("stage", "dns")
            state["active"] = False
            save_state(state)
            return {"paused": True, "stage": state["stage"],
                    "message": dns_res.get("message", ""),
                    "state": state}

        state["stage"] = "ssl"
        save_state(state)
        cert_pem = key_pem = ""
        cert_load_error = None
        if custom_cert is not None:
            try:
                cert_pem, key_pem = _read_cert_pair(custom_cert)
            except Exception as exc:
                cert_load_error = exc
                _logger.warning("custom-сертификат не прочитан: %s", exc)
                _emit(progress,
                      f"custom-сертификат не прочитан: {exc}")
        ssl_mode = (state.get("ssl") or {}).get("mode")
        if ssl_mode == "custom":
            ssl_res = ensure_custom_cert(
                cl, state, domain, rid, cert_pem, key_pem,
                progress=progress)
        else:
            try:
                ssl_res = ensure_le_cert(
                    cl, state, domain, rid, progress=progress,
                    sleep_fn=sleep_fn, poll_interval=poll_interval,
                    max_polls=max_polls, max_force_retries=max_force_retries)
            except GcoreError as le_exc:
                if cert_load_error is not None:
                    raise GcoreError(
                        f"{le_exc}; fallback custom не прочитан: "
                        f"{cert_load_error}") from le_exc
                if not cert_pem or not key_pem:
                    raise
                _emit(progress, f"LE не удался ({le_exc}); fallback на custom")
                ssl_res = ensure_custom_cert(
                    cl, state, domain, rid, cert_pem, key_pem,
                    progress=progress)
        if ssl_res.get("paused"):
            state["stage"] = "ssl_pending"
            state["active"] = False
            save_state(state)
            return {"paused": True, "stage": "ssl_pending",
                    "message": ssl_res.get("message", ""), "state": state}

        ensure_https_redirect(cl, state, rid, progress=progress)

        config.vwn_conf_set("GCORE_DOMAIN", domain)
        state["stage"] = "activate"
        save_state(state)
        before_dns = state.get("dns") or {}
        before_a = dns_record_type(before_dns) == "a"
        before_ip = before_dns.get("managed_ip")
        from vwn.modules import cdn as _cdn_mod
        provider_before = _cdn_mod.provider()
        edge_ip = None
        migrated = False
        if activate:
            try:
                edge_ip = _activate_gcore(domain, progress=progress, scan=scan)
            except Exception:
                cur_state = load_state()
                cur_dns = cur_state.get("dns") or {}
                if (dns_record_type(cur_dns) == "a"
                        and cur_dns.get("managed_ip")
                        and (not before_a
                             or cur_dns.get("managed_ip") != before_ip)):
                    try:
                        _rollback_to_cname_locked(
                            domain, cur_state, client=cl, dns_client=dns_client,
                            token=token, confirm=None, progress=progress,
                            verify_dns=False)
                    except Exception as r_exc:
                        _logger.warning(
                            "не удалось откатить DNS на CNAME после сбоя "
                            "активации: %s", r_exc)
                raise
            # set_provider мог сохранить prev_connect_host в state на диске.
            fresh = load_state()
            if fresh:
                state = fresh
            state["edge_ip"] = edge_ip
            if dns_mode == "gcore":
                sync_dns_for_ip(
                    edge_ip, state=state, domain=domain, client=cl,
                    dns_client=dns_client, token=token, confirm=confirm,
                    progress=progress, verify_dns=verify_dns,
                    check_dns=check_dns, allow_migration=True,
                    best_effort=True, use_lock=True)
                cur_dns = state.get("dns") or {}
                migrated = (dns_record_type(cur_dns) == "a"
                            and cur_dns.get("managed_ip") == edge_ip
                            and (not before_a or before_ip != edge_ip))
        try:
            state["stage"] = "active"
            state["active"] = bool(activate)
            save_state(state)
        except Exception:
            if migrated:
                try:
                    _rollback_to_cname_locked(
                        domain, state, client=cl, dns_client=dns_client,
                        token=token, confirm=None, progress=progress,
                        verify_dns=False)
                except Exception as r_exc:
                    _logger.warning(
                        "не удалось откатить DNS на CNAME после сбоя "
                        "сохранения state: %s", r_exc)
            if provider_before and _cdn_mod.provider() != provider_before:
                try:
                    _cdn_mod.set_provider(provider_before)
                    prev_host = str(state.get("prev_connect_host") or "")
                    if prev_host:
                        _cdn_mod.apply_ip(prev_host)
                except Exception as p_exc:
                    _logger.warning(
                        "не удалось откатить CDN-провайдера на %s: %s",
                        provider_before, p_exc)
            raise
        _emit(progress, "Gcore CDN настроен и активирован")
        return {"paused": False, "stage": "active", "edge_ip": edge_ip,
                "state": state}


def resume(domain: str | None = None, **kwargs) -> dict:
    state = load_state()
    dom = domain or state.get("domain") or config.vwn_conf_get("GCORE_DOMAIN") or ""
    if not dom:
        raise GcoreError("Нет домена для продолжения (GCORE_DOMAIN/state пусты)")
    return setup(dom, **kwargs)


def retry_certificate(domain: str | None = None, **kwargs) -> dict:
    kwargs["retry_ssl"] = True
    return resume(domain, **kwargs)


def status() -> dict:
    from vwn.modules import cdn as _cdn
    state = load_state()
    prov = _cdn.provider()
    active = bool(state.get("active")) and prov == "gcore"
    stage = state.get("stage", "")
    if stage == "active" and prov != "gcore":
        stage = "returned"
    dns = state.get("dns") or {}
    return {
        "provider": prov,
        "domain": state.get("domain") or _cdn.gcore_domain() or "",
        "stage": stage,
        "active": active,
        "origin_group_id": state.get("origin_group_id"),
        "resource_id": state.get("resource_id"),
        "ssl": state.get("ssl") or {},
        "dns": dns,
        "record_type": dns_record_type(dns),
        "managed_ip": dns.get("managed_ip") or "",
        "auto_pin": dns.get("auto_pin") is not False,
        "dns_target": dns_target(state),
        "edge_ip": state.get("edge_ip", ""),
        "updated_at": state.get("updated_at", ""),
    }


# ── Return / teardown ──────────────────────────────────────────────

def return_to_cloudflare() -> dict:
    """Вернуться на Cloudflare: восстановить рабочий CF connect_host и подписки.

    DNS основного домена не трогается; Gcore-ресурс остаётся (удаление — teardown).
    State помечается active=False/stage=returned.
    """
    from vwn.modules import cdn as _cdn
    state = load_state()
    prev = str(state.get("prev_connect_host") or "").strip()
    if _cdn.provider() != "cloudflare":
        _cdn.set_provider("cloudflare")
    restored = ""
    if prev and _cdn.apply_ip(prev):
        restored = prev
    if not restored:
        candidate = _cdn.find_best("auto_scan") or ""
        if candidate and _cdn.apply_ip(candidate):
            restored = candidate
    if state:
        state["active"] = False
        state["stage"] = "returned"
        state["prev_connect_host"] = restored or prev
        save_state(state)
    return {"provider": "cloudflare", "connect_host": restored,
            "stage": "returned"}


def teardown(domain: str | None = None, *, token: str | None = None,
             client: GcoreClient | None = None, dns_client=None,
             confirm=None, progress=None, restore_dns: bool = True,
             delete_resource: bool = True,
             delete_origin_group: bool = True) -> dict:
    state = load_state()
    dom = domain or state.get("domain") or config.vwn_conf_get("GCORE_DOMAIN") or ""
    if not dom:
        raise GcoreError("Нет домена для teardown (GCORE_DOMAIN/state пусты)")
    with _Lock():
        state = load_state()
        dom = domain or state.get("domain") or dom
        if (state.get("domain")
                and str(state.get("domain")).strip().lower()
                != dom.strip().lower()):
            raise GcoreError(
                f"state относится к другому домену: {state.get('domain')!r}"
                f" (ожидается {dom!r})")
        with _DnsLock():
            return _teardown_under_locks(
                state, dom, client=client, dns_client=dns_client,
                token=token, confirm=confirm, progress=progress,
                restore_dns=restore_dns, delete_resource=delete_resource,
                delete_origin_group=delete_origin_group)


def _teardown_under_locks(state: dict, dom: str, *,
                          client: GcoreClient | None = None,
                          dns_client=None, token: str | None = None,
                          confirm=None, progress=None,
                          restore_dns: bool = True,
                          delete_resource: bool = True,
                          delete_origin_group: bool = True) -> dict:
    from vwn.modules import cdn_dns
    cl = client or GcoreClient(token=token)
    dns_state = state.get("dns") or {}
    result: dict = {"domain": dom, "dns_restored": False,
                    "resource_deleted": False, "origin_group_deleted": False}
    if restore_dns and dns_state:
        mode = dns_state.get("mode")
        zone = dns_state.get("zone")
        has_snapshot = "previous_records" in dns_state
        restore_gcore = bool(zone and has_snapshot)
        if restore_gcore:
            dz = dns_client
            if dz is None:
                dz = cdn_dns.GcoreDnsClient(api=cl)
            _emit(progress, "Восстановление DNS-снимка")
            target = dns_target(state)
            managed_ip = dns_state.get("managed_ip")
            snapshot = dns_state.get("previous_records") or []
            if target or managed_ip:
                snapshot = cdn_dns.filter_snapshot(
                    snapshot, target, managed_ip=managed_ip)
            cdn_dns.restore_snapshot(
                dz, zone, dom, snapshot, exclude_target=target or None,
                managed_ip=managed_ip)
            result["dns_restored"] = True
        elif mode == "manual":
            if confirm is not None:
                if not _confirm(confirm, {
                        "type": "dns_manual_delete", "domain": dom}):
                    raise GcoreError("Удаление ручной DNS-записи отменено")
            else:
                _require_confirm(confirm, {
                    "type": "dns_manual_delete", "domain": dom})
            result["dns_manual_confirmed"] = True
        elif mode == "gcore":
            _logger.warning(
                "teardown: в state нет previous_records — DNS %s не восстановлен",
                dom)
            result["dns_restore_skipped"] = "no_snapshot"

    rid = state.get("resource_id")
    if delete_resource and rid is not None:
        try:
            cl.patch_resource(rid, {"active": False})
        except GcoreError as exc:
            if exc.status != 404:
                raise
        try:
            cl.delete_resource(rid)
        except GcoreError as exc:
            if exc.status != 404:
                raise
        result["resource_deleted"] = True
        state["resource_id"] = None
        save_state(state)

    gid = state.get("origin_group_id")
    if delete_origin_group and gid is not None:
        try:
            group = cl.get_origin_group(gid)
        except GcoreError as exc:
            if exc.status != 404:
                raise
            group = {}
        if group.get("has_related_resources") is False:
            _emit(progress, "Удаление origin group")
            try:
                cl.delete_origin_group(gid)
            except GcoreError as exc:
                if exc.status != 404:
                    raise
            result["origin_group_deleted"] = True
        else:
            result["origin_group_kept"] = True

    prev_cf = str(state.get("prev_connect_host") or "").strip()
    from vwn.modules import cdn as _cdn
    if _cdn.provider() == "gcore":
        _cdn.set_provider("cloudflare")
        if prev_cf:
            restored = _cdn.apply_ip(prev_cf)
            result["cf_connect_host_restored"] = bool(restored)
            if not restored:
                _logger.warning(
                    "не удалось восстановить CF connect_host %s", prev_cf)
        result["provider"] = "cloudflare"
    else:
        result["provider"] = _cdn.provider()
    clear_state()
    return result
