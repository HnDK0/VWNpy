import os
import subprocess

import pytest
from click.testing import CliRunner

from vwn.core import config
from vwn.modules import backup


class R:
    returncode = 0
    stdout = ""
    stderr = ""

    def __init__(self, rc=0, out="", err=""):
        self.returncode = rc
        self.stdout = out
        self.stderr = err


@pytest.fixture
def env(tmp_path, monkeypatch):
    sd = tmp_path / "systemd"
    sd.mkdir()
    monkeypatch.setattr(config, "SYSTEMD_DIR", str(sd))
    monkeypatch.setattr(backup, "BACKUP_DIR", str(tmp_path / "backups"))
    monkeypatch.setattr(config, "MIHOMO_BIN", str(tmp_path / "mihomo-bin"))
    return {"tmp": tmp_path, "systemd": sd}


def test_expand_paths_globs_and_dedup(env, monkeypatch):
    tmp = env["tmp"]
    sd = env["systemd"]
    (sd / "xray-reality.service").write_text("x")
    (sd / "xray-grpc.service").write_text("x")
    (sd / "mihomo-reality.service").write_text("x")
    (tmp / "conf").mkdir()
    (tmp / "conf" / "a.txt").write_text("x")
    monkeypatch.setattr(backup, "BACKUP_PATHS", [
        str(sd / "xray-*.service"),
        str(sd / "mihomo-*.service"),
        str(tmp / "conf"),
        str(tmp / "conf" / "a.txt"),
        str(tmp / "missing"),
    ])
    got = backup.expand_paths()
    assert got == sorted({
        str(sd / "xray-reality.service"),
        str(sd / "xray-grpc.service"),
        str(sd / "mihomo-reality.service"),
        str(tmp / "conf"),
        str(tmp / "conf" / "a.txt"),
    })


def test_create_backup_includes_expanded_units(env, monkeypatch):
    sd = env["systemd"]
    (sd / "xray-reality.service").write_text("x")
    (sd / "mihomo-reality.service").write_text("x")
    monkeypatch.setattr(backup, "BACKUP_PATHS", [
        str(sd / "xray-*.service"), str(sd / "mihomo-*.service"),
    ])
    calls = []

    def fake_run(cmd, *a, **kw):
        calls.append(list(cmd))
        if cmd[0] == "tar":
            open(cmd[2], "wb").close()
        return R()
    monkeypatch.setattr(backup.shell, "run", fake_run)
    ok, path = backup.create_backup()
    assert ok
    assert os.path.basename(path).startswith("vwn_")
    assert path.endswith(".tar.gz")
    tar_cmd = calls[0]
    assert tar_cmd[:3] == ["tar", "-czf", path]
    assert str(sd / "xray-reality.service") in tar_cmd
    assert str(sd / "mihomo-reality.service") in tar_cmd


def test_create_backup_empty_and_failure(env, monkeypatch):
    monkeypatch.setattr(backup, "BACKUP_PATHS", [str(env["tmp"] / "nope")])
    ok, msg = backup.create_backup()
    assert not ok and "Нечего" in msg

    (env["tmp"] / "file").write_text("x")
    monkeypatch.setattr(backup, "BACKUP_PATHS", [str(env["tmp"] / "file")])
    monkeypatch.setattr(backup.shell, "run",
                        lambda *a, **k: R(1, "", "disk full"))
    ok, msg = backup.create_backup()
    assert not ok and "disk full" in msg


def test_list_and_delete_backups(env):
    bdir = env["tmp"] / "backups"
    bdir.mkdir()
    (bdir / "vwn_20260101_000000.tar.gz").write_text("a")
    (bdir / "vwn_20260102_000000.tar.gz").write_text("b")
    (bdir / "other.txt").write_text("c")
    assert backup.list_backups() == [
        "vwn_20260102_000000.tar.gz", "vwn_20260101_000000.tar.gz"]
    assert backup.delete_backup("vwn_20260101_000000.tar.gz") is True
    assert not (bdir / "vwn_20260101_000000.tar.gz").exists()
    assert backup.delete_backup("../etc/passwd") is False
    assert backup.delete_backup("nope.tar.gz") is False


def _make_units(env):
    sd = env["systemd"]
    (sd / "xray-reality.service").write_text("x")
    (sd / "mihomo-reality.service").write_text("x")
    (sd / "nginx.service").write_text("x")


def test_restore_switches_core_disables_other_and_restarts_active(env, monkeypatch):
    tmp = env["tmp"]
    _make_units(env)
    (tmp / "mihomo-bin").write_text("bin")
    bdir = tmp / "backups"
    bdir.mkdir()
    archive = bdir / "vwn_20260102_000000.tar.gz"
    archive.write_text("fake")
    monkeypatch.setattr(config, "vwn_conf_set",
                        lambda k, v: _set_conf(k, v))
    calls = []

    def fake_run(cmd, *a, **kw):
        calls.append(list(cmd))
        if cmd[:2] == ["tar", "-xzf"]:
            _set_conf("CORE", "mihomo")
        return R()
    monkeypatch.setattr(backup.shell, "run", fake_run)

    ok, msg = backup.restore_backup(archive.name)
    assert ok, msg
    assert ["systemctl", "stop", "xray-reality"] in calls
    assert ["systemctl", "disable", "xray-reality"] in calls
    assert ["systemctl", "disable", "mihomo-reality"] not in calls
    assert ["systemctl", "restart", "mihomo-reality"] in calls
    assert ["systemctl", "restart", "xray-reality"] not in calls
    assert ["systemctl", "restart", "nginx"] in calls
    assert ["systemctl", "daemon-reload"] in calls
    tar_i = calls.index(["tar", "-xzf", str(archive), "-C", "/"])
    stop_i = calls.index(["systemctl", "stop", "xray-reality"])
    assert stop_i < tar_i
    assert calls.index(["nginx", "-t"]) < calls.index(
        ["systemctl", "restart", "nginx"])


def _set_conf(k, v):
    original = config.vwn_conf_set
    # обойти monkeypatch-обёртку и записать настоящий vwn.conf
    config._write_conf_lines(_conf_lines(k, v))


def _conf_lines(k, v):
    lines = []
    path = config.vwn_conf_path()
    if os.path.isfile(path):
        with open(path, encoding="utf-8") as fh:
            for raw in fh:
                line = raw.rstrip("\n")
                if line.split("=", 1)[0] == k:
                    continue
                lines.append(line)
    lines.append(f"{k}={v}")
    return lines


def test_restore_truncated_archive_restarts_services_and_returns_error(env, monkeypatch):
    tmp = env["tmp"]
    _make_units(env)
    bdir = tmp / "backups"
    bdir.mkdir()
    archive = bdir / "vwn_20260102_000000.tar.gz"
    archive.write_text("broken")
    calls = []

    def fake_run(cmd, *a, **kw):
        calls.append(list(cmd))
        if cmd[:2] == ["tar", "-xzf"]:
            return R(2, "", "gzip: unexpected end of file")
        return R()
    monkeypatch.setattr(backup.shell, "run", fake_run)

    ok, msg = backup.restore_backup(archive.name)
    assert ok is False
    assert "Ошибка распаковки" in msg
    assert ["systemctl", "restart", "xray-reality"] in calls
    assert ["systemctl", "restart", "nginx"] in calls
    assert calls.index(["tar", "-xzf", str(archive), "-C", "/"]) < \
        calls.index(["systemctl", "restart", "xray-reality"])


def test_restore_skips_nonexistent_units(env, monkeypatch):
    # Только xray-reality.service, nginx.service нет
    sd = env["systemd"]
    (sd / "xray-reality.service").write_text("x")
    bdir = env["tmp"] / "backups"
    bdir.mkdir()
    archive = bdir / "vwn_20260102_000000.tar.gz"
    archive.write_text("fake")
    calls = []

    def fake_run(cmd, *a, **kw):
        calls.append(list(cmd))
        return R()
    monkeypatch.setattr(backup.shell, "run", fake_run)

    ok, _ = backup.restore_backup(archive.name)
    assert ok
    assert ["systemctl", "restart", "xray-reality"] in calls
    assert ["systemctl", "restart", "nginx"] not in calls
    assert not any("xray-grpc" in c for c in calls)


def test_unit_exists_ignores_distro_system_units(env, monkeypatch):
    real_isfile = os.path.isfile
    system_units = {
        "/lib/systemd/system/nginx.service",
        "/usr/lib/systemd/system/nginx.service",
    }

    def fake_isfile(path):
        if os.fspath(path) in system_units:
            return True
        return real_isfile(path)

    monkeypatch.setattr(os.path, "isfile", fake_isfile)
    assert backup._unit_exists("nginx") is False
    (env["systemd"] / "nginx.service").write_text("x")
    assert backup._unit_exists("nginx") is True


def test_restore_snapshot_failure_changes_nothing(env, monkeypatch):
    tmp = env["tmp"]
    managed = tmp / "managed.txt"
    managed.write_text("old")
    monkeypatch.setattr(backup, "BACKUP_PATHS", [str(managed)])
    _make_units(env)
    bdir = tmp / "backups"
    bdir.mkdir()
    archive = bdir / "vwn_20260102_000000.tar.gz"
    archive.write_text("fake")
    calls = []

    def fake_run(cmd, *a, **kw):
        calls.append(list(cmd))
        if cmd[:2] == ["tar", "-czf"]:
            return R(1, "", "snapshot disk full")
        return R()
    monkeypatch.setattr(backup.shell, "run", fake_run)

    ok, msg = backup.restore_backup(archive.name)
    assert ok is False
    assert "Ошибка снимка" in msg and "snapshot disk full" in msg
    assert not any(c[:2] in (["tar", "-xzf"], ["systemctl", "stop"])
                   for c in calls)
    assert managed.read_text() == "old"


def test_restore_nginx_fail_removes_new_files_and_rolls_back(env, monkeypatch):
    tmp = env["tmp"]
    managed = tmp / "managed"
    managed.mkdir()
    old_file = managed / "old.txt"
    old_file.write_text("old")
    new_file = managed / "new.txt"
    outside = tmp / "outside.txt"
    monkeypatch.setattr(backup, "BACKUP_PATHS", [str(managed)])
    _make_units(env)
    bdir = tmp / "backups"
    bdir.mkdir()
    archive = bdir / "vwn_20260102_000000.tar.gz"
    archive.write_text("fake")
    calls = []
    nginx_check = {"n": 0}

    def fake_run(cmd, *a, **kw):
        calls.append(list(cmd))
        if cmd[:2] == ["tar", "-tzf"]:
            return R(0, out=f"{new_file}\n{outside}\n{old_file}\n")
        if cmd[:2] == ["tar", "-czf"]:
            with open(cmd[2], "wb") as fh:
                fh.write(b"snapshot")
            return R()
        if cmd[:2] == ["tar", "-xzf"] and cmd[2] == str(archive):
            new_file.write_text("new")
            outside.write_text("new")
            return R()
        if cmd[:2] == ["tar", "-xzf"]:
            return R()
        if cmd == ["nginx", "-t"]:
            nginx_check["n"] += 1
            if nginx_check["n"] == 1:
                return R(1, "", "nginx: configuration test failed")
            return R()
        return R()
    monkeypatch.setattr(backup.shell, "run", fake_run)

    ok, msg = backup.restore_backup(archive.name)
    assert ok is False
    assert "nginx -t" in msg
    assert not new_file.exists()
    assert outside.exists()
    assert old_file.read_text() == "old"
    snap_cmds = [c for c in calls if c[:2] == ["tar", "-czf"]]
    assert snap_cmds, "snapshot must be created before restore"
    snapshot = snap_cmds[0][2]
    assert not os.path.exists(snapshot)
    restore_calls = [c for c in calls
                     if c[:3] == ["tar", "-xzf", snapshot]]
    assert restore_calls
    restore_i = calls.index(restore_calls[0])
    assert ["systemctl", "daemon-reload"] in calls[restore_i:]
    assert ["systemctl", "restart", "nginx"] in calls[restore_i:]


def test_restore_success_removes_snapshot(env, monkeypatch):
    tmp = env["tmp"]
    managed = tmp / "managed.txt"
    managed.write_text("old")
    monkeypatch.setattr(backup, "BACKUP_PATHS", [str(managed)])
    _make_units(env)
    bdir = tmp / "backups"
    bdir.mkdir()
    archive = bdir / "vwn_20260102_000000.tar.gz"
    archive.write_text("fake")
    snapshots = []

    def fake_run(cmd, *a, **kw):
        if cmd[:2] == ["tar", "-czf"]:
            snapshots.append(cmd[2])
            with open(cmd[2], "wb") as fh:
                fh.write(b"snapshot")
        return R()
    monkeypatch.setattr(backup.shell, "run", fake_run)

    ok, _ = backup.restore_backup(archive.name)
    assert ok
    assert snapshots
    assert all(not os.path.exists(p) for p in snapshots)


def test_restore_restart_failure_rolls_back(env, monkeypatch):
    tmp = env["tmp"]
    managed = tmp / "managed.txt"
    managed.write_text("old")
    monkeypatch.setattr(backup, "BACKUP_PATHS", [str(managed)])
    _make_units(env)
    bdir = tmp / "backups"
    bdir.mkdir()
    archive = bdir / "vwn_20260102_000000.tar.gz"
    archive.write_text("fake")
    calls = []

    def fake_run(cmd, *a, **kw):
        calls.append(list(cmd))
        if cmd[:2] == ["tar", "-czf"]:
            with open(cmd[2], "wb") as fh:
                fh.write(b"snapshot")
        if cmd == ["systemctl", "restart", "xray-reality"]:
            return R(1, "", "restart failed")
        return R()
    monkeypatch.setattr(backup.shell, "run", fake_run)

    ok, msg = backup.restore_backup(archive.name)
    assert ok is False
    assert "restart xray-reality" in msg
    assert any(c[:2] == ["tar", "-xzf"] and c[2] != str(archive)
               for c in calls)


def test_restore_missing_or_bad_name(env):
    ok, msg = backup.restore_backup("nope.tar.gz")
    assert not ok and "не найден" in msg
    ok, msg = backup.restore_backup("../evil.tar.gz")
    assert not ok and "Некорректное имя" in msg


def test_full_remove_paths_contains_key_paths():
    raw = backup.FULL_REMOVE_PATHS
    joined = "\n".join(raw)
    for key in ("/etc/systemd/system/xray-*",
                "/etc/systemd/system/mihomo-*",
                "/usr/local/lib/vwn",
                "/usr/local/share/xray",
                "/etc/cron.d/acme-renew",
                "/etc/fail2ban/jail.local",
                "/etc/ssh/sshd_config.d/00-vwn.conf",
                "/etc/nginx/conf.d/xray.conf",
                "/etc/nginx/cert",
                "/usr/local/etc/xray",
                "/usr/local/etc/mihomo",
                "/usr/local/bin/vwn",
                "/usr/local/lib/vwnpy/venv"):
        assert key in joined
    backup_paths = "\n".join(backup.BACKUP_PATHS)
    assert "/etc/systemd/system/xray-*.service" in backup_paths
    assert "/etc/systemd/system/mihomo-*.service" in backup_paths
    assert "/usr/local/etc/mihomo" in backup_paths


def test_full_remove_paths_expands_globs(env, monkeypatch):
    sd = env["systemd"]
    f = sd / "xray-reality.service"
    f.write_text("x")
    monkeypatch.setattr(backup, "FULL_REMOVE_PATHS", [str(sd / "xray-*")])
    assert backup.full_remove_paths() == [str(f)]


def test_cli_backup_and_restore(env, monkeypatch):
    from vwn import cli as vcli
    from vwn.modules import backup as bmod

    f = env["tmp"] / "vwn_20260102_000000.tar.gz"
    f.write_bytes(b"x" * 2048)
    monkeypatch.setattr(bmod, "create_backup", lambda: (True, str(f)))
    r = CliRunner().invoke(vcli.cli, ["backup"])
    assert r.exit_code == 0, r.output
    assert "Бэкап:" in r.output

    monkeypatch.setattr(bmod, "list_backups", lambda: ["vwn_20260102_000000.tar.gz"])
    monkeypatch.setattr(bmod, "restore_backup", lambda name: (False, "boom"))
    r = CliRunner().invoke(vcli.cli, ["restore"])
    assert r.exit_code != 0
    assert "boom" in r.output

    monkeypatch.setattr(bmod, "restore_backup", lambda name: (True, "Восстановлено."))
    r = CliRunner().invoke(vcli.cli, ["restore"])
    assert r.exit_code == 0
    assert "Восстановлено." in r.output


# ── Task 3.10: warning при swallowed OSError chmod/remove ──────────

def test_backup_delete_failure_logs_warning(env, monkeypatch, caplog):
    bdir = env["tmp"] / "backups"
    bdir.mkdir()
    archive = bdir / "vwn_20260101_000000.tar.gz"
    archive.write_text("a")
    monkeypatch.setattr(
        backup.os, "remove",
        lambda p: (_ for _ in ()).throw(OSError("rm denied")))

    with caplog.at_level("WARNING"):
        assert backup.delete_backup(archive.name) is False
    assert "не удалось удалить" in caplog.text


def test_backup_chmod_failure_still_returns_archive_and_logs(
        env, monkeypatch, caplog):
    tmp = env["tmp"]
    src = tmp / "file"
    src.write_text("x")
    monkeypatch.setattr(backup, "BACKUP_PATHS", [str(src)])
    monkeypatch.setattr(backup.shell, "run",
                        lambda *a, **k: R(0, "", ""))
    real_chmod = os.chmod

    def fake_chmod(path, mode):
        if str(path).endswith(".tar.gz"):
            raise OSError("chmod denied")
        return real_chmod(path, mode)

    monkeypatch.setattr(backup.os, "chmod", fake_chmod)
    with caplog.at_level("WARNING"):
        ok, path = backup.create_backup()
    assert ok and path.endswith(".tar.gz")
    assert "не удалось выставить права" in caplog.text


def test_managed_paths_include_nested_glob_entries_and_hide_snapshots(env, monkeypatch):
    sd = env["systemd"]
    dropin = sd / "xray-reality.service.d"
    dropin.mkdir()
    nested = dropin / "no-journal.conf"
    nested.write_text("x")
    monkeypatch.setattr(backup, "BACKUP_PATHS",
                        [str(sd / "xray-*.service.d")])
    assert backup._is_managed_path(str(nested))
    assert backup._archive_managed_paths(str(nested) + "\n") == [str(nested)]
    bdir = env["tmp"] / "backups"
    bdir.mkdir()
    (bdir / "vwn_20260101_000000.tar.gz").write_text("x")
    (bdir / ".restore_20260101_000000_1.tar.gz").write_text("x")
    assert backup.list_backups() == ["vwn_20260101_000000.tar.gz"]
    assert backup._valid_name(".restore_20260101_000000_1.tar.gz") is False


def test_restore_rollback_snapshot_failure_keeps_snapshot(env, monkeypatch):
    tmp = env["tmp"]
    managed = tmp / "managed.txt"
    managed.write_text("old")
    monkeypatch.setattr(backup, "BACKUP_PATHS", [str(managed)])
    _make_units(env)
    bdir = tmp / "backups"
    bdir.mkdir()
    archive = bdir / "vwn_20260102_000000.tar.gz"
    archive.write_text("fake")
    snapshots = []

    def fake_run(cmd, *a, **kw):
        if cmd[:2] == ["tar", "-czf"]:
            snapshots.append(cmd[2])
            with open(cmd[2], "wb") as fh:
                fh.write(b"snapshot")
            return R()
        if cmd[:2] == ["tar", "-xzf"] and cmd[2] == str(archive):
            return R(2, "", "corrupt archive")
        if cmd[:2] == ["tar", "-xzf"]:
            return R(1, "", "rollback disk full")
        return R()
    monkeypatch.setattr(backup.shell, "run", fake_run)

    ok, msg = backup.restore_backup(archive.name)
    assert ok is False
    assert "откат снимка не удался" in msg
    assert snapshots and os.path.exists(snapshots[0])
    assert snapshots[0] not in backup.list_backups()


def test_restore_unexpected_exception_removes_snapshot(env, monkeypatch):
    tmp = env["tmp"]
    managed = tmp / "managed.txt"
    managed.write_text("old")
    monkeypatch.setattr(backup, "BACKUP_PATHS", [str(managed)])
    _make_units(env)
    bdir = tmp / "backups"
    bdir.mkdir()
    archive = bdir / "vwn_20260102_000000.tar.gz"
    archive.write_text("fake")
    snapshots = []

    def fake_run(cmd, *a, **kw):
        if cmd[:2] == ["tar", "-czf"]:
            snapshots.append(cmd[2])
            with open(cmd[2], "wb") as fh:
                fh.write(b"snapshot")
        return R()
    monkeypatch.setattr(backup.shell, "run", fake_run)
    modes = []

    def fake_activate(registry, strict):
        modes.append(strict)
        if strict:
            raise RuntimeError("registry boom")
        return True, ""

    monkeypatch.setattr(backup, "_activate_restored", fake_activate)

    with pytest.raises(RuntimeError, match="registry boom"):
        backup.restore_backup(archive.name)
    assert modes == [True, False]
    assert snapshots and not os.path.exists(snapshots[0])
