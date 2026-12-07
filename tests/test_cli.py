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

import json
from unittest.mock import Mock


def test_cli_enables_ai(monkeypatch, capsys):

    engine = Mock()
    engine.scan.return_value = []

    monkeypatch.setattr(
        "sentinel.cli.HybridAnalysisEngine",
        lambda: engine,
    )

    monkeypatch.setattr(
        "sys.argv",
        ["main.py", "scan", "vulnerable_app", "--ai"],
    )

    from sentinel.cli import main

    main()

    engine.scan.assert_called_once_with(
        "vulnerable_app",
        use_ai=True,
    )


def test_cli_disables_ai_by_default(monkeypatch, capsys):

    engine = Mock()
    engine.scan.return_value = []

    monkeypatch.setattr(
        "sentinel.cli.HybridAnalysisEngine",
        lambda: engine,
    )

    monkeypatch.setattr(
        "sys.argv",
        ["main.py", "scan", "vulnerable_app"],
    )

    from sentinel.cli import main

    main()

    engine.scan.assert_called_once_with(
        "vulnerable_app",
        use_ai=False,
    )


def test_cli_supports_ai_json(monkeypatch, capsys):

    engine = Mock()

    engine.scan.return_value = [
        {
            "rule_id": "S001",
            "ai_status": "completed",
            "ai_analysis": {
                "severity": "HIGH",
            },
        }
    ]

    monkeypatch.setattr(
        "sentinel.cli.HybridAnalysisEngine",
        lambda: engine,
    )

    monkeypatch.setattr(
        "sys.argv",
        [
            "main.py",
            "scan",
            "vulnerable_app",
            "--ai",
            "--format",
            "json",
        ],
    )

    from sentinel.cli import main

    main()

    output = json.loads(capsys.readouterr().out)

    assert output[0]["ai_status"] == "completed"


def test_cli_json_excludes_raw_source(monkeypatch, capsys):

    monkeypatch.setattr(
        "sys.argv",
        [
            "main.py",
            "scan",
            "vulnerable_app",
            "--format",
            "json",
        ],
    )

    from sentinel.cli import main

    main()

    output = json.loads(capsys.readouterr().out)

    assert len(output) == 2

    assert all(
        "code" not in finding
        for finding in output
    )


def test_cli_rejects_unknown_option(monkeypatch, capsys):

    monkeypatch.setattr(
        "sys.argv",
        [
            "main.py",
            "scan",
            "vulnerable_app",
            "--unknown",
        ],
    )

    from sentinel.cli import main

    main()

    assert "Invalid format" in capsys.readouterr().out