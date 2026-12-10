import pytest

from sentinel.analyzer import analyze_file
from sentinel.rules import RULES
from sentinel.metadata import build_safe_metadata
from sentinel.guardrails import apply_output_guardrails
from sentinel.models import SecurityAnalysis


@pytest.mark.parametrize(
    "source, expected_rule",
    [
        ("eval(user_input)", "S002"),
        ("builtins.eval(user_input)", "S002"),
        ("exec(user_input)", "S003"),
        ("builtins.exec(user_input)", "S003"),
        ("os.system(command)", "S004"),
        (
            "subprocess.run(command, shell=True)",
            "S004",
        ),
        (
            "subprocess.Popen(command, shell=True)",
            "S004",
        ),
        ("pickle.loads(data)", "S005"),
        ("pickle.load(file)", "S005"),
        ("hashlib.md5(data)", "S006"),
        ("hashlib.sha1(data)", "S006"),
        (
            'cursor.execute(f"SELECT * FROM users WHERE id={uid}")',
            "S007",
        ),
        (
            'cursor.execute("SELECT * FROM users WHERE id=" + uid)',
            "S007",
        ),
        (
            'cursor.execute("SELECT * FROM users WHERE id=%s" % uid)',
            "S007",
        ),
        (
            'cursor.execute("SELECT * FROM users WHERE id={}".format(uid))',
            "S007",
        ),
    ],
)
def test_detects_security_rule(
    tmp_path,
    source,
    expected_rule,
):

    file_path = tmp_path / "example.py"

    file_path.write_text(source)

    findings = analyze_file(file_path)

    assert any(
        finding["rule_id"] == expected_rule
        for finding in findings
    )


@pytest.mark.parametrize(
    "source",
    [
        "int(user_input)",
        "json.loads(data)",
        'subprocess.run(["git", "status"], shell=False)',
        "hashlib.sha256(data)",
        "hashlib.sha512(data)",
        'cursor.execute("SELECT * FROM users")',
        (
            'cursor.execute("SELECT * FROM users WHERE id=?", (uid,))'
        ),
    ],
)
def test_does_not_flag_safe_patterns(
    tmp_path,
    source,
):

    file_path = tmp_path / "safe.py"

    file_path.write_text(source)

    assert analyze_file(file_path) == []


@pytest.mark.parametrize("rule_id", RULES.keys())
def test_all_rules_have_safe_metadata(rule_id):

    metadata = build_safe_metadata({
        "rule_id": rule_id,
        "code": "private source code",
    })

    assert metadata["rule_id"] == rule_id
    assert "code" not in metadata
    assert "private source code" not in str(metadata)


@pytest.mark.parametrize("rule_id", RULES.keys())
def test_all_rules_have_output_guardrails(rule_id):

    analysis = SecurityAnalysis(
        title="Security finding",
        severity="HIGH",
        confidence="MEDIUM",
        explanation="Example explanation.",
        impact="Example impact.",
        recommendation="Example recommendation.",
        secure_code_example="untrusted generated code",
    )

    result = apply_output_guardrails(
        analysis,
        rule_id,
    )

    assert (
        result.secure_code_example
        == RULES[rule_id].secure_code_example
    )

    assert (
        result.secure_code_example
        != "untrusted generated code"
    )