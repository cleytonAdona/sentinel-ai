import sys
import json
from sentinel.cli import main


def test_cli_shows_help(monkeypatch, capsys):
    monkeypatch.setattr(sys, "argv", ["main.py", "--help"])

    main()

    captured = capsys.readouterr()

    assert "Usage:" in captured.out


def test_cli_unknown_command(monkeypatch, capsys):
    monkeypatch.setattr(sys, "argv", ["main.py", "delete", "vulnerable_app"])

    main()

    captured = capsys.readouterr()

    assert "Unknown command: delete" in captured.out

def test_cli_scan_shows_findings(monkeypatch, capsys):
    monkeypatch.setattr(
        sys,
        "argv",
        ["main.py", "scan", "vulnerable_app"]
    )

    main()

    captured = capsys.readouterr()

    assert "[S001] vulnerable_app/app.py:2 - Hardcoded secret: api_key" in captured.out
    assert "[S001] vulnerable_app/app.py:3 - Hardcoded secret: database_password" in captured.out

def test_cli_scan_json_format(monkeypatch, capsys):
    monkeypatch.setattr(
        sys,
        "argv",
        ["main.py", "scan", "vulnerable_app", "--format", "json"]
    )

    main()

    captured = capsys.readouterr()

    result = json.loads(captured.out)

    assert result[0]["rule_id"] == "S001"

def test_cli_rejects_wrong_format_order(monkeypatch, capsys):
    monkeypatch.setattr(
        sys,
        "argv",
        ["main.py", "scan", "vulnerable_app", "json", "--format"]
    )

    main()

    captured = capsys.readouterr()

    assert "Invalid format" in captured.out