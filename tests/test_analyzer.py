
import json
import ast
from pathlib import Path


from sentinel.analyzer import looks_like_secret, is_hardcoded_secret, analyze_file

def test_password_variable_looks_like_secret():
    result = looks_like_secret("database_password")

    assert result is True

def test_normal_variable_is_not_secret():
    result = looks_like_secret("debug")

    assert result is False

def test_hardcoded_string_is_secret():
    value_node = ast.Constant(value="abc123")

    result = is_hardcoded_secret(value_node)

    assert result is True

def test_empty_string_is_not_secret():
    value_node = ast.Constant(value="")

    result = is_hardcoded_secret(value_node)

    assert result is False

def test_function_call_is_not_hardcoded_secret():
    tree = ast.parse('API_KEY = os.getenv("API_KEY")')

    value_node = tree.body[0].value

    result = is_hardcoded_secret(value_node)

    assert result is False

def test_placeholder_is_not_secret():
    value_node = ast.Constant(value="dummy")

    result = is_hardcoded_secret(value_node)

    assert result is False

def test_analyze_file_returns_findings():
    file_path = Path("vulnerable_app/app.py")

    findings = analyze_file(file_path)

    assert len(findings) == 2
    assert findings[0]["rule_id"] == "S001"
    assert findings[1]["variable"] == "database_password"
    assert findings[0]["file"] == "vulnerable_app/app.py"

def test_dummy_prefix_is_not_secret():
    value_node = ast.Constant(value="dummy_api_key")

    result = is_hardcoded_secret(value_node)

    assert result is False

def test_dummy_in_middle_is_still_secret():
    value_node = ast.Constant(value="my_dummy_api_key")

    result = is_hardcoded_secret(value_node)

    assert result is True

def test_annotated_assignment_is_detected(tmp_path):
    file_path = tmp_path / "example.py"
    file_path.write_text('API_KEY: str = "abc123"')

    findings = analyze_file(file_path)

    assert len(findings) == 1

def test_annotated_assignment_without_value():
    tree = ast.parse("API_KEY: str")

    node = tree.body[0]

    result = is_hardcoded_secret(node.value)

    assert result is False

def test_multiple_assignment_detects_both_secrets(tmp_path):
    file_path = tmp_path / "example.py"
    file_path.write_text('API_KEY = TOKEN = "abc123"')

    findings = analyze_file(file_path)

    assert len(findings) == 2
    assert findings[0]["variable"] == "api_key"
    assert findings[1]["variable"] == "token"

def test_duplicate_assignment_generates_one_finding(tmp_path):
    file_path = tmp_path / "example.py"
    file_path.write_text('API_KEY = API_KEY = "abc123"')

    findings = analyze_file(file_path)

    assert len(findings) == 1

def test_same_variable_on_different_lines(tmp_path):
    file_path = tmp_path / "example.py"

    file_path.write_text(
        'API_KEY = "abc123"\n'
        'API_KEY = "xyz789"'
    )

    findings = analyze_file(file_path)

    assert len(findings) == 2

def test_finding_contains_source_code(tmp_path):
    file_path = tmp_path / "example.py"
    file_path.write_text('API_KEY = "abc123"')

    findings = analyze_file(file_path)

    assert findings[0]["code"] == 'API_KEY = "abc123"'

def test_hardcoded_secret_has_high_severity(tmp_path):
    file_path = tmp_path / "example.py"
    file_path.write_text('API_KEY = "abc123"')

    findings = analyze_file(file_path)

    assert findings[0]["severity"] == "HIGH"

def test_hardcoded_secret_has_confidence(tmp_path):
    file_path = tmp_path / "example.py"
    file_path.write_text('API_KEY = "abc123"')

    findings = analyze_file(file_path)

    assert findings[0]["confidence"] == "MEDIUM"

def test_findings_can_be_converted_to_json(tmp_path):
    file_path = tmp_path / "example.py"
    file_path.write_text('API_KEY = "abc123"')

    findings = analyze_file(file_path)

    json_text = json.dumps(findings)

    result = json.loads(json_text)

    assert result[0]["rule_id"] == "S001"

