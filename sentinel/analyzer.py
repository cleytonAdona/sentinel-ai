import ast

from pathlib import Path

from sentinel.rules import RULES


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

    return any(
        keyword in variable_name
        for keyword in SECRET_KEYWORDS
    )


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


def get_call_name(node: ast.AST) -> str:

    if isinstance(node, ast.Name):
        return node.id

    if isinstance(node, ast.Attribute):

        parent = get_call_name(node.value)

        if parent:
            return f"{parent}.{node.attr}"

    return ""


def is_dynamic_string(node: ast.AST) -> bool:

    if isinstance(node, ast.JoinedStr):
        return True

    if isinstance(node, ast.BinOp):

        return isinstance(
            node.op,
            (ast.Add, ast.Mod),
        )

    if isinstance(node, ast.Call):

        return (
            isinstance(node.func, ast.Attribute)
            and node.func.attr == "format"
        )

    return False


def detect_call_rules(node: ast.Call) -> list[str]:

    name = get_call_name(node.func)
    detected = []

    if name in ("eval", "builtins.eval"):
        detected.append("S002")

    if name in ("exec", "builtins.exec"):
        detected.append("S003")

    if name == "os.system":
        detected.append("S004")

    if name in (
        "subprocess.run",
        "subprocess.Popen",
        "subprocess.call",
        "subprocess.check_call",
        "subprocess.check_output",
    ):

        for keyword in node.keywords:

            if (
                keyword.arg == "shell"
                and isinstance(keyword.value, ast.Constant)
                and keyword.value.value is True
            ):

                detected.append("S004")
                break

    if name in (
        "pickle.load",
        "pickle.loads",
    ):

        detected.append("S005")

    if name in (
        "hashlib.md5",
        "hashlib.sha1",
    ):

        detected.append("S006")

    if (
        isinstance(node.func, ast.Attribute)
        and node.func.attr in ("execute", "executemany")
        and node.args
        and is_dynamic_string(node.args[0])
    ):

        detected.append("S007")

    return detected


def create_finding(
    rule_id: str,
    variable: str,
    node: ast.AST,
    file_path: Path,
    lines: list[str],
) -> dict:

    rule = RULES[rule_id]

    return {
        "rule_id": rule.rule_id,
        "variable": variable,
        "line": node.lineno,
        "file": str(file_path),
        "code": lines[node.lineno - 1],
        "severity": rule.severity,
        "confidence": rule.confidence,
    }


def analyze_file(file_path: Path) -> list[dict]:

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

                if not isinstance(target, ast.Name):
                    continue

                variable_name = target.id.lower()

                if variable_name in seen_variables:
                    continue

                seen_variables.add(variable_name)

                if (
                    looks_like_secret(variable_name)
                    and is_hardcoded_secret(node.value)
                ):

                    findings.append(
                        create_finding(
                            "S001",
                            variable_name,
                            node,
                            file_path,
                            lines,
                        )
                    )

        if isinstance(node, ast.Call):

            for rule_id in detect_call_rules(node):

                findings.append(
                    create_finding(
                        rule_id,
                        get_call_name(node.func),
                        node,
                        file_path,
                        lines,
                    )
                )

    return findings