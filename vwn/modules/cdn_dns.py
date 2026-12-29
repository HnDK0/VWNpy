"""Gcore DNS API (зона домена) + manual-режим.

Cloudflare DNS не используется и не изменяется.
"""

from __future__ import annotations

import ipaddress
import logging
import re
import urllib.parse

from vwn.core import shell

_logger = logging.getLogger(__name__)


class DnsError(RuntimeError):
    pass


def _norm_name(name: str) -> str:
    return (name or "").strip().rstrip(".").lower()


def _items(resp) -> list:
    if resp is None:
        return []
    if isinstance(resp, list):
        return resp
    if isinstance(resp, dict):
        if isinstance(resp.get("results"), list):
            return resp["results"]
        if isinstance(resp.get("rrsets"), list):
            return resp["rrsets"]
        if isinstance(resp.get("zones"), list):
            return resp["zones"]
        if resp.get("name"):
            return [resp]
    return []


def _q(name: str) -> str:
    return urllib.parse.quote(name, safe="")


class GcoreDnsClient:
    """Тонкая обёртка над Gcore API с базой /dns (тот же токен/троттлинг)."""

    def __init__(self, token: str | None = None, api=None):
        if api is None:
            from vwn.modules.gcore_cdn import GcoreClient
            api = GcoreClient(token=token)
        self.api = api

    def request(self, method: str, path: str, data=None, params=None):
        return self.api.request(method, path, data=data, params=params)

    def find_zone(self, domain: str) -> str:
        """Найти зону в Gcore DNS обходом меток: cdn.example.com → ..."""
        labels = _norm_name(domain).split(".")
        candidates = [".".join(labels[i:]) for i in range(len(labels))]
        for cand in candidates:
            resp = self.request(
                "GET", "/dns/v2/zones",
                params={"name": cand, "exact_match": "true"})
            for zone in _items(resp):
                if isinstance(zone, dict):
                    zname = zone.get("name") or zone.get("zone")
                    if _norm_name(zname) == cand:
                        return zname.rstrip(".")
        raise DnsError(
            f"Зона для {domain} не найдена в Gcore DNS (проверьте NS/аккаунт)")

    def get_rrsets(self, zone: str) -> list[dict]:
        resp = self.request("GET", f"/dns/v2/zones/{_q(zone)}/rrsets")
        return [r for r in _items(resp) if isinstance(r, dict)]

    def put_rrset(self, zone: str, name: str, rtype: str,
                  resource_records: list[dict], ttl: int = 300,
                  meta=None):
        body = {"resource_records": resource_records, "ttl": int(ttl)}
        if meta is not None:
            body["meta"] = meta
        return self.request(
            "PUT",
            f"/dns/v2/zones/{_q(zone)}/{_q(name)}/{_q(rtype)}",
            data=body)

    def delete_rrset(self, zone: str, name: str, rtype: str):
        return self.request(
            "DELETE", f"/dns/v2/zones/{_q(zone)}/{_q(name)}/{_q(rtype)}")


# ── Snapshot / CNAME ───────────────────────────────────────────────

def apex_rrsets(rrsets: list[dict], domain: str,
                types=("A", "AAAA", "CNAME")) -> list[dict]:
    out = []
    want = _norm_name(domain)
    for rr in rrsets:
        name = _norm_name(rr.get("name", ""))
        rtype = str(rr.get("type", "")).upper()
        if name == want and (not types or rtype in types):
            out.append(rr)
    return out


def _record_contents(rr: dict) -> list[str]:
    vals: list[str] = []
    for rec in rr.get("resource_records") or []:
        if isinstance(rec, dict):
            content = rec.get("content")
            if isinstance(content, (list, tuple)):
                vals.extend(str(x) for x in content)
            elif content is not None:
                vals.append(str(content))
        elif isinstance(rec, str):
            vals.append(rec)
    return [_norm_name(v) for v in vals if str(v).strip()]


def _is_target_cname(rr: dict, target: str) -> bool:
    if str(rr.get("type", "")).upper() != "CNAME":
        return False
    want = _norm_name(target)
    return bool(want) and want in _record_contents(rr)


def _is_a_record(rr: dict, ip: str) -> bool:
    if str(rr.get("type", "")).upper() != "A":
        return False
    want = str(ip or "").strip()
    return bool(want) and _record_contents(rr) == [want]


def filter_snapshot(snapshot: list[dict], target: str,
                    managed_ip: str | None = None) -> list[dict]:
    """Убрать из снимка наши apex-CNAME(target) и managed A."""
    out = []
    for rr in snapshot or []:
        if target and _is_target_cname(rr, target):
            continue
        if managed_ip and _is_a_record(rr, managed_ip):
            continue
        out.append(rr)
    return out


def snapshot_apex(client: GcoreDnsClient, zone: str,
                  domain: str, exclude_target: str | None = None,
                  exclude_ip: str | None = None) -> list[dict]:
    rows = apex_rrsets(client.get_rrsets(zone), domain)
    snap = []
    for rr in rows:
        if exclude_target and _is_target_cname(rr, exclude_target):
            continue
        if exclude_ip and _is_a_record(rr, exclude_ip):
            continue
        item = {
            "name": rr.get("name") or domain,
            "type": str(rr.get("type", "")).upper(),
            "ttl": rr.get("ttl", 300),
            "resource_records": rr.get("resource_records") or [],
        }
        if rr.get("meta") is not None:
            item["meta"] = rr.get("meta")
        snap.append(item)
    return snap


def put_cname(client: GcoreDnsClient, zone: str, domain: str,
              target: str, ttl: int = 300) -> dict:
    resp = client.put_rrset(
        zone, domain, "CNAME",
        [{"content": [target], "enabled": True}], ttl=ttl)
    return resp if isinstance(resp, dict) else {}


def put_a(client: GcoreDnsClient, zone: str, domain: str,
          ip: str, ttl: int = 300) -> dict:
    resp = client.put_rrset(
        zone, domain, "A",
        [{"content": [ip], "enabled": True}], ttl=ttl)
    return resp if isinstance(resp, dict) else {}


def _find_warnings(resp) -> list[str]:
    warnings: list[str] = []
    if isinstance(resp, dict):
        for w in resp.get("warnings") or []:
            warnings.append(str(w))
        if resp.get("warning"):
            warnings.append(str(resp["warning"]))
    return warnings


def apply_cname(client: GcoreDnsClient, zone: str, domain: str,
                target: str, confirm_delete=None, ttl: int = 300,
                snapshot: "list[dict] | None" = None,
                on_snapshot=None) -> dict:
    """Снимок apex → подтверждение удаления A/AAAA/CNAME → PUT CNAME."""
    if snapshot is None:
        snap = snapshot_apex(client, zone, domain, exclude_target=target)
    else:
        snap = filter_snapshot(snapshot, target)
    if on_snapshot is not None:
        on_snapshot(snap)
    current = [
        rr for rr in apex_rrsets(client.get_rrsets(zone), domain)
        if not _is_target_cname(rr, target)
    ]
    deleted: list[str] = []
    if current:
        if confirm_delete is None:
            raise DnsError(
                "Требуется подтверждение удаления A/AAAA/CNAME в apex")
        if not confirm_delete(current):
            raise DnsError(
                "Удаление конфликтующих apex-записей отменено пользователем")
    try:
        if current:
            deleted = _delete_records(client, zone, domain, current)
        resp = put_cname(client, zone, domain, target, ttl=ttl)
    except Exception:
        if current:
            _restore_rrsets(client, zone, domain, current)
        raise
    return {
        "zone": zone,
        "snapshot": snap,
        "warnings": _find_warnings(resp),
        "deleted": deleted,
    }


def _delete_records(client: GcoreDnsClient, zone: str, domain: str,
                    records: list[dict]) -> list[str]:
    deleted: set[str] = set()
    seen: set[tuple[str, str]] = set()
    for rr in records:
        rtype = str(rr.get("type", "")).upper()
        name = rr.get("name") or domain
        if not rtype or (name, rtype) in seen:
            continue
        seen.add((name, rtype))
        client.delete_rrset(zone, name, rtype)
        deleted.add(rtype)
    return sorted(deleted)


def _restore_rrsets(client: GcoreDnsClient, zone: str, domain: str,
                    records: list[dict]) -> None:
    """Вернуть удалённые при неудачном PUT rrset'ы (идемпотентный PUT)."""
    seen: set[tuple[str, str]] = set()
    for rr in records or []:
        name = rr.get("name") or domain
        rtype = str(rr.get("type", "")).upper()
        if not rtype or (name, rtype) in seen:
            continue
        seen.add((name, rtype))
        kwargs: dict = {"ttl": int(rr.get("ttl") or 300)}
        if rr.get("meta") is not None:
            kwargs["meta"] = rr.get("meta")
        try:
            client.put_rrset(zone, name, rtype,
                             rr.get("resource_records") or [], **kwargs)
        except Exception as exc:
            _logger.warning(
                "не удалось восстановить %s %s (%s) после сбоя PUT: %s",
                name, rtype, domain, exc)


def _verify_apex_a(client: GcoreDnsClient, zone: str, domain: str,
                   ip: str) -> None:
    rows = apex_rrsets(client.get_rrsets(zone), domain)
    cnames = [rr for rr in rows if str(rr.get("type", "")).upper() == "CNAME"]
    aaaas = [rr for rr in rows if str(rr.get("type", "")).upper() == "AAAA"]
    a_vals: list[str] = []
    for rr in rows:
        if str(rr.get("type", "")).upper() == "A":
            a_vals.extend(_record_contents(rr))
    if cnames or aaaas or set(a_vals) != {ip}:
        raise DnsError(
            f"Readback apex A для {domain} не совпал с {ip}: "
            f"A={sorted(set(a_vals))} CNAME={len(cnames)} AAAA={len(aaaas)}")


def apply_a(client: GcoreDnsClient, zone: str, domain: str, ip: str,
            target: str = "", managed_ip: str | None = None,
            confirm_delete=None, ttl: int = 300,
            snapshot: "list[dict] | None" = None,
            on_snapshot=None, verify: bool = True) -> dict:
    """Pinned apex A: заменить наш CNAME или прошлый managed A.

    Чужие CNAME/A/AAAA удаляются только после подтверждения. При сбое PUT A
    восстанавливает наш CNAME target. A→A — один PUT без удалений.
    """
    want = str(ip or "").strip()
    try:
        ipaddress.IPv4Address(want)
    except ValueError as exc:
        raise DnsError(f"Некорректный IPv4 для A-записи: {ip!r}") from exc
    exclude_ip = str(managed_ip or want).strip()
    if snapshot is None:
        snap = snapshot_apex(client, zone, domain, exclude_target=target,
                             exclude_ip=exclude_ip)
    else:
        snap = filter_snapshot(snapshot, target, managed_ip=exclude_ip)
    if on_snapshot is not None:
        on_snapshot(snap)
    current = apex_rrsets(client.get_rrsets(zone), domain)
    our_cnames = [rr for rr in current if _is_target_cname(rr, target)]
    our_a = [rr for rr in current
             if _is_a_record(rr, want)
             or (managed_ip and _is_a_record(rr, managed_ip))]
    conflicts: list[dict] = []
    for rr in current:
        if _is_target_cname(rr, target):
            continue
        rtype = str(rr.get("type", "")).upper()
        if rtype == "A" and (
                _is_a_record(rr, want)
                or (managed_ip and _is_a_record(rr, managed_ip))):
            continue
        conflicts.append(rr)
    if conflicts:
        if confirm_delete is None:
            raise DnsError(
                "Требуется подтверждение удаления конфликтующих apex-записей")
        if not confirm_delete(conflicts):
            raise DnsError("Удаление конфликтующих apex-записей отменено")
    deleted: list[str] = []
    to_delete = list(conflicts) + list(our_cnames)
    try:
        deleted.extend(_delete_records(client, zone, domain, conflicts))
        deleted.extend(_delete_records(client, zone, domain, our_cnames))
        resp = put_a(client, zone, domain, want, ttl=ttl)
    except Exception:
        if to_delete:
            _restore_rrsets(client, zone, domain, to_delete)
        raise
    if verify:
        _verify_apex_a(client, zone, domain, want)
    return {
        "zone": zone,
        "snapshot": snap,
        "warnings": _find_warnings(resp),
        "deleted": sorted(set(deleted)),
        "ip": want,
    }


def rollback_to_cname(client: GcoreDnsClient, zone: str, domain: str,
                      target: str, managed_ip: str | None = None,
                      confirm_delete=None, ttl: int = 300,
                      verify: bool = True) -> dict:
    """Вернуть apex на CNAME target: удалить наш A, PUT CNAME."""
    if not str(target or "").strip():
        raise DnsError("Нет target для отката apex на CNAME")
    current = apex_rrsets(client.get_rrsets(zone), domain)
    our_a = [rr for rr in current if managed_ip
             and _is_a_record(rr, managed_ip)]
    conflicts: list[dict] = []
    for rr in current:
        if _is_target_cname(rr, target):
            continue
        if managed_ip and _is_a_record(rr, managed_ip):
            continue
        conflicts.append(rr)
    if conflicts:
        if confirm_delete is None:
            raise DnsError(
                "Требуется подтверждение удаления конфликтующих apex-записей")
        if not confirm_delete(conflicts):
            raise DnsError("Откат на CNAME отменён пользователем")
    deleted: list[str] = []
    to_delete = list(conflicts) + list(our_a)
    try:
        deleted.extend(_delete_records(client, zone, domain, conflicts))
        deleted.extend(_delete_records(client, zone, domain, our_a))
        resp = put_cname(client, zone, domain, target, ttl=ttl)
    except Exception:
        if to_delete:
            _restore_rrsets(client, zone, domain, to_delete)
        raise
    if verify:
        rows = apex_rrsets(client.get_rrsets(zone), domain)
        if not any(_is_target_cname(rr, target) for rr in rows):
            raise DnsError(
                f"Readback CNAME для {domain} → {target} не подтверждён")
        if any(str(rr.get("type", "")).upper() in ("A", "AAAA")
               for rr in rows):
            raise DnsError(
                f"Readback после rollback: apex A/AAAA остался для {domain}")
    return {
        "zone": zone,
        "warnings": _find_warnings(resp),
        "deleted": sorted(set(deleted)),
        "target": target,
    }


def restore_snapshot(client: GcoreDnsClient, zone: str, domain: str,
                     snapshot: list[dict],
                     exclude_target: str | None = None,
                     managed_ip: str | None = None) -> None:
    """Удалить текущие apex A/AAAA/CNAME и восстановить снимок.

    Снимок, содержащий наш CDN-target или managed A, не возвращает их на
    apex. При exclude_target исключается только этот target (если
    пользователь вернул исходный CNAME вручную, снимок восстановит его).
    """
    current = apex_rrsets(client.get_rrsets(zone), domain)
    seen: set[tuple[str, str]] = set()
    for rr in current:
        name = rr.get("name") or domain
        rtype = str(rr.get("type", "")).upper()
        if (name, rtype) in seen:
            continue
        seen.add((name, rtype))
        client.delete_rrset(zone, name, rtype)
    for rr in snapshot or []:
        name = rr.get("name") or domain
        rtype = str(rr.get("type", "")).upper()
        if not rtype:
            continue
        if rtype == "CNAME" and exclude_target and _is_target_cname(
                rr, exclude_target):
            continue
        if rtype == "A" and managed_ip and _is_a_record(rr, managed_ip):
            continue
        if rr.get("meta") is not None:
            client.put_rrset(zone, name, rtype,
                             rr.get("resource_records") or [],
                             ttl=int(rr.get("ttl") or 300),
                             meta=rr.get("meta"))
        else:
            client.put_rrset(zone, name, rtype,
                             rr.get("resource_records") or [],
                             ttl=int(rr.get("ttl") or 300))


def manual_instructions(domain: str, target: str) -> str:
    return (
        f"Создайте в DNS запись для {domain}:\n"
        f"  {domain}. CNAME {target}  (TTL 300)\n"
        "Для apex-домена Gcore Managed DNS использует CNAME flattening;\n"
        "удалите конфликтующие A/AAAA/CNAME на apex. Учтите: CNAME flattening\n"
        "может выбрать проблемный edge IP. После активации при желании\n"
        "можно вручную заменить apex на A-запись выбранного edge IP\n"
        "(connect_host; авто-переключение в manual-режиме не выполняется).\n"
        "После применения записи продолжите мастер (проверка dig)."
    )


def _dig_lines(args: list[str], timeout: int = 8) -> list[str]:
    try:
        r = shell.run(["dig", "+short", *args], capture=True, check=False,
                      timeout=timeout)
    except Exception:
        return []
    if getattr(r, "returncode", 1) != 0:
        return []
    return [line.strip() for line in (r.stdout or "").splitlines() if line.strip()]


def check_public_dns(domain: str, target: str | None = None) -> bool:
    """Публичная проверка CNAME/edge IP (dig через 1.1.1.1).

    Если target задан и dig вернул CNAME — True только при совпадении;
    A-фолбэк допустим только когда CNAME не вернулся вовсе.
    """
    if target:
        cnames = _dig_lines(["CNAME", domain, "@1.1.1.1"])
        if cnames:
            return any(_norm_name(row) == _norm_name(target)
                       for row in cnames)
    ips = _dig_lines(["A", domain, "@1.1.1.1"])
    return any(re.fullmatch(r"\d+\.\d+\.\d+\.\d+", row) for row in ips)


def check_public_a(domain: str, ip: str) -> bool:
    """Строгая проверка pinned A: A == {ip}, нет CNAME и AAAA."""
    want = str(ip or "").strip()
    try:
        ipaddress.IPv4Address(want)
    except ValueError:
        return False
    ips = set(_dig_lines(["A", domain, "@1.1.1.1"]))
    if ips != {want}:
        return False
    if _dig_lines(["CNAME", domain, "@1.1.1.1"]):
        return False
    if _dig_lines(["AAAA", domain, "@1.1.1.1"]):
        return False
    return True


def _is_gcore_ns(name: str) -> bool:
    ns = _norm_name(name)
    return (ns == "ns1.gcorelabs.net" or ns == "ns2.gcdn.services"
            or ns.endswith(".gcorelabs.net") or ns.endswith(".gcdn.services"))


def check_public_ns(domain: str) -> "tuple[bool, list[str]]":
    """Проверить публичные NS домена: Gcore-ли (ns1.gcorelabs.net и т.д.)."""
    rows = _dig_lines(["+time=1", "+tries=1", "NS", domain, "@1.1.1.1"],
                      timeout=3)
    names = [_norm_name(row) for row in rows if row.strip()]
    if not names:
        return False, []
    return all(_is_gcore_ns(n) for n in names), names
