import ast
from pathlib import Path

SECRET_KEYWORDS = {
    "password",
    "secret",
    "api_key",
    "token",
}

PLACEHOLDER_VALUES = {
    "example",
    "changeme",
    "dummy",
}

def looks_like_secret(variable_name: str) -> bool:
    for keyword in SECRET_KEYWORDS:
        if keyword in variable_name:
            return True

    return False

def is_hardcoded_secret(value_node: ast.AST) -> bool:
    if not isinstance(value_node, ast.Constant):
        return False

    if not isinstance(value_node.value, str):
        return False

    if value_node.value == "":
        return False

    normalized_value = value_node.value.lower()

    if normalized_value in PLACEHOLDER_VALUES:
        return False

    if normalized_value.startswith("dummy_"):
        return False

    return True

def analyze_file(file_path: Path):
    code = file_path.read_text()
    tree = ast.parse(code)
    lines = code.splitlines()

    findings = []

    for node in ast.walk(tree):

        if isinstance(node, (ast.Assign, ast.AnnAssign)):
            seen_variables = set()
            if isinstance(node, ast.Assign):
                targets = node.targets
            else:
                targets = [node.target]
            for target in targets:
                if isinstance(target, ast.Name):
                    variable_name = target.id.lower()
                    if variable_name in seen_variables:
                        continue

                    seen_variables.add(variable_name)
                    if looks_like_secret(variable_name):
                            if is_hardcoded_secret(node.value):
                                finding = {
                                    "rule_id": "S001",
                                    "variable": variable_name,
                                    "line": node.lineno,
                                    "file": str(file_path),
                                    "code": lines[node.lineno - 1],
                                    "severity": "HIGH",
                                    "confidence": "MEDIUM"
                                }

                                findings.append(finding)

    return findings

    
                          
