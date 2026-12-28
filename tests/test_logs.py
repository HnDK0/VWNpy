from vwn.modules import logs


def test_setup_logrotate_reopens_xray_logs(monkeypatch, tmp_path):
    p = tmp_path / "xray"
    monkeypatch.setattr(logs, "_LOGROTATE_CONF", str(p))
    logs.setup_logrotate()
    text = p.read_text(encoding="utf-8")
    assert "postrotate" in text
    assert "try-restart xray-reality xray-grpc xray-xhttp xray-ws" in text
    assert "reload nginx" in text
    assert "/var/log/psiphon/*.log /var/log/tor/*.log" in text


def test_setup_ssl_cron_daily_valid_schedule(monkeypatch, tmp_path):
    p = tmp_path / "acme-renew"
    monkeypatch.setattr(logs, "_SSL_CRON", str(p))
    logs.setup_ssl_cron()
    text = p.read_text(encoding="utf-8")
    assert "0 3 * * * root" in text
    assert "*/35" not in text
