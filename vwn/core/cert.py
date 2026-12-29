"""Выпуск SSL-сертификата для loopback-nginx (gRPC/XHTTP клиенты валидируют TLS).

Reality на 443 сертификат НЕ требует (TLS без сертификата), поэтому
сертификат нужен только nginx-у на 127.0.0.1:8443.

Методы:
  self       — самоподписанный (openssl, без сети; для тестов/быстрого старта)
  standalone — acme.sh --issue --standalone (нужен свободный 80-й порт)
  cf         — acme.sh --issue --dns dns_cf (нужны CF_Email + CF_Key)
"""

import inspect
import os

from vwn.core import config, shell
from vwn.core.validate import validate_domain


def provision_cert(domain: str, method: str = "self",
                   cf_email: str = "", cf_key: str = "") -> None:
    """Выпустить/обновить сертификат в CERT_DIR (cert.pem + cert.key)."""
    validate_domain(domain)
    os.makedirs(config.CERT_DIR, exist_ok=True)
    cert = os.path.join(config.CERT_DIR, "cert.pem")
    key = os.path.join(config.CERT_DIR, "cert.key")

    if method == "self":
        _self_signed(domain, cert, key)
    elif method in ("standalone", "cf"):
        _acme_issue(domain, method, cert, key, cf_email, cf_key)
    else:
        raise ValueError(f"Неизвестный cert-method: {method}")


def _self_signed(domain: str, cert: str, key: str) -> None:
    # SAN обязателен: Go/xray отвергает сертификаты только с CN (legacy Common Name)
    shell.run(["openssl", "req", "-x509", "-nodes", "-days", "3650",
               "-newkey", "rsa:2048", "-keyout", key, "-out", cert,
               "-subj", f"/CN={domain}",
               "-addext", f"subjectAltName=DNS:{domain}"], check=True)
    os.chmod(key, 0o600)
    # для self-signed цепочка доверия == сам сертификат
    chain = os.path.join(config.CERT_DIR, "chain.pem")
    with open(cert, "rb") as fh:
        data = fh.read()
    with open(chain, "wb") as fh:
        fh.write(data)
    os.chmod(chain, 0o644)


def _acme_issue(domain: str, method: str, cert: str, key: str,
                cf_email: str, cf_key: str) -> None:
    home = os.path.expanduser("~")
    acme = os.path.join(home, ".acme.sh", "acme.sh")
    if not os.path.exists(acme):
        _ensure_acme(home)

    issue = [acme, "--issue", "-d", domain, "--server", "letsencrypt"]
    owned_rule = False
    if method == "cf":
        if not (cf_email and cf_key):
            shell.die("Для cert-method=cf нужны --cf-email и --cf-key")
        env = dict(os.environ, CF_Email=cf_email, CF_Key=cf_key)
        issue += ["--dns", "dns_cf"]
    else:  # standalone
        from vwn.modules import security
        add_owned = getattr(security, "_ufw_add_owned_rule", None)
        if add_owned is not None:
            owned_rule = bool(add_owned(80, "tcp", "acme.sh standalone"))
            if not owned_rule:
                state_fn = getattr(security, "_ufw_rule_state", None)
                if state_fn is not None:
                    try:
                        _, comments = state_fn(80, "tcp")
                        owned_rule = "acme.sh standalone" in comments
                    except Exception:
                        pass
        else:
            security.ufw_allow(80, "tcp", "acme.sh standalone")
            owned_rule = True
        env = os.environ
        issue += ["--standalone"]
    try:
        r = shell.run(issue, check=False, capture=True, env=env)
        rc = getattr(r, "returncode", 1) if r is not None else 1
        if rc not in (0, 2):
            detail = ((getattr(r, "stderr", None)
                       or getattr(r, "stdout", None) or "").strip())
            raise RuntimeError(
                f"acme.sh --issue завершился с кодом {rc}: "
                f"{detail[:300] or 'нет вывода'}")
    finally:
        if method == "standalone":
            _ufw_release_standalone(owned_rule)

    chain = os.path.join(config.CERT_DIR, "chain.pem")
    shell.run([acme, "--install-cert", "-d", domain,
               "--fullchain-file", cert, "--key-file", key,
               "--ca-file", chain],
              check=True, capture=True)
    if not (os.path.isfile(cert) and os.path.isfile(key)):
        raise RuntimeError("acme.sh не установил cert.pem/cert.key")
    os.chmod(key, 0o600)
    os.chmod(chain, 0o644)
    if os.name == "posix" and (os.stat(key).st_mode & 0o777) != 0o600:
        raise RuntimeError("Не удалось выставить права 0600 на cert.key")


def _ufw_release_standalone(owned: bool) -> None:
    if not owned:
        return
    from vwn.modules import security
    deny = security.ufw_deny
    if "comment" in inspect.signature(deny).parameters:
        deny(80, "tcp", "acme.sh standalone")
    else:
        deny(80, "tcp")


def _ensure_acme(home: str) -> None:
    acme = os.path.join(home, ".acme.sh", "acme.sh")
    if os.path.exists(acme):
        return
    # fallback: git clone если curl https://get.acme.sh не работает (DNS хостера)
    installer = os.path.join(home, "acme.sh-install.sh")
    ok = shell.run(["curl", "-fL", "--connect-timeout", "10",
                    "https://get.acme.sh", "-o", installer], check=False)
    if ok.returncode == 0:
        shell.run(["sh", installer], check=True)
        if os.path.exists(installer):
            os.remove(installer)
    else:
        if not shell.run(["which", "git"], check=False).returncode == 0:
            from vwn.core import system
            system.install_package("git")
        shell.run(["git", "clone", "--depth=1",
                    "https://github.com/acmesh-official/acme.sh.git",
                    os.path.join(home, "acme.sh")], check=True)
        shell.run(["sh", os.path.join(home, "acme.sh", "acme.sh"), "--install"],
                  check=True)
    if not os.path.exists(acme):
        shell.die("acme.sh не установился: ни curl, ни git не сработали")
    # acme.sh defaults to ZeroSSL; switch to Let's Encrypt
    shell.run([acme, "--set-default-ca", "--server", "letsencrypt"],
              check=True, capture=True)
