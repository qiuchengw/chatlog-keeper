"""In-process `prepare-key` contract: scan + verify + cache, safe output only."""

from __future__ import annotations

import json

import pytest

from chatlog_keeper import cli, wechat_key_scan

KEY_HEX = "ab" * 32


def test_prepare_key_scans_and_caches_in_process_without_echoing_secrets(
    monkeypatch, capsys, tmp_path
):
    seen = {}

    def fake_scan(data_root):
        seen["scan_root"] = data_root
        return KEY_HEX

    def fake_set_key(source, key, data_root=None):
        seen["set_key"] = (source, key, data_root)
        return {
            "source": source,
            "ok": True,
            "saved_to": "C:/private/secrets/wechat_key.ref",
            "error": None,
        }

    monkeypatch.setattr(wechat_key_scan, "scan_master_passphrase", fake_scan)
    monkeypatch.setattr(cli, "_set_key", fake_set_key)

    assert cli.main(["prepare-key", "--source", "wechat", "--data-root", str(tmp_path)]) == 0
    output = capsys.readouterr().out
    payload = json.loads(output)

    assert payload == {"source": "wechat", "ok": True, "method": "readonly-scan"}
    assert KEY_HEX not in output
    assert "private" not in output
    assert "saved_to" not in payload
    assert seen == {
        "scan_root": str(tmp_path),
        "set_key": ("wechat", KEY_HEX, str(tmp_path)),
    }


def test_prepare_key_returns_scan_error_without_calling_set_key(
    monkeypatch, capsys, tmp_path
):
    called = []

    def fail_scan(_data_root):
        raise wechat_key_scan.ScanError("no_weixin_process")

    monkeypatch.setattr(wechat_key_scan, "scan_master_passphrase", fail_scan)
    monkeypatch.setattr(cli, "_set_key", lambda *_a, **_k: called.append(True))

    assert cli.main(["prepare-key", "--source", "wechat", "--data-root", str(tmp_path)]) == 1
    payload = json.loads(capsys.readouterr().out)

    assert payload == {
        "source": "wechat",
        "ok": False,
        "reason": "no_weixin_process",
    }
    assert called == []


def test_prepare_key_maps_set_key_failure_to_safe_reason(
    monkeypatch, capsys, tmp_path
):
    monkeypatch.setattr(
        wechat_key_scan, "scan_master_passphrase", lambda _root: KEY_HEX
    )
    monkeypatch.setattr(
        cli,
        "_set_key",
        lambda *_a, **_k: {
            "source": "wechat",
            "ok": False,
            "saved_to": None,
            "error": "WeChat key did not pass local database verification",
        },
    )

    assert cli.main(["prepare-key", "--source", "wechat", "--data-root", str(tmp_path)]) == 1
    output = capsys.readouterr().out
    payload = json.loads(output)

    assert payload == {"source": "wechat", "ok": False, "reason": "set_key_failed"}
    assert KEY_HEX not in output
    assert "verification" not in output


def test_prepare_key_auto_detects_data_root_and_reports_missing(
    monkeypatch, capsys, tmp_path
):
    seen = {}
    monkeypatch.setattr(cli.wechat_db, "find_weixin_data_root", lambda: tmp_path)
    monkeypatch.setattr(
        wechat_key_scan,
        "scan_master_passphrase",
        lambda root: seen.setdefault("root", root) and KEY_HEX,
    )
    monkeypatch.setattr(
        cli, "_set_key", lambda source, key, data_root=None: {"ok": True}
    )

    assert cli.main(["prepare-key", "--source", "wechat"]) == 0
    assert seen == {"root": str(tmp_path)}
    assert json.loads(capsys.readouterr().out)["ok"] is True

    monkeypatch.setattr(cli.wechat_db, "find_weixin_data_root", lambda: None)
    assert cli.main(["prepare-key", "--source", "wechat"]) == 1
    assert json.loads(capsys.readouterr().out) == {
        "source": "wechat",
        "ok": False,
        "reason": "data_root_missing",
    }


def test_scan_rejects_unsupported_platform(monkeypatch, tmp_path):
    monkeypatch.setattr(wechat_key_scan.os, "name", "posix")
    with pytest.raises(wechat_key_scan.ScanError) as exc:
        wechat_key_scan.scan_master_passphrase(str(tmp_path))
    assert exc.value.code == "unsupported_platform"
