
import ast

from sentinel.analyzer import looks_like_secret


REDACTED = b'"[REDACTED]"'


def is_secret_target(target: ast.AST) -> bool:
    if isinstance(target, ast.Name):
        return looks_like_secret(target.id.lower())

    if isinstance(target, ast.Attribute):
        return looks_like_secret(target.attr.lower())

    if isinstance(target, ast.Subscript):
        key = target.slice

        if isinstance(key, ast.Constant):
            if isinstance(key.value, str):
                return looks_like_secret(key.value.lower())

    return False


def sanitize_code(code: str) -> str:
    tree = ast.parse(code)

    source = code.encode("utf-8")
    line_offsets = [0]

    for index, byte in enumerate(source):
        if byte == 10:
            line_offsets.append(index + 1)

    replacements = []

    for node in ast.walk(tree):
        if not isinstance(node, (ast.Assign, ast.AnnAssign)):
            continue

        if isinstance(node, ast.Assign):
            targets = node.targets
        else:
            targets = [node.target]

        value = node.value

        if not isinstance(value, ast.Constant):
            continue

        if not isinstance(value.value, str):
            continue

        if not any(is_secret_target(target) for target in targets):
            continue

        start = (
            line_offsets[value.lineno - 1]
            + value.col_offset
        )

        end = (
            line_offsets[value.end_lineno - 1]
            + value.end_col_offset
        )

        replacements.append((start, end))

    for start, end in sorted(replacements, reverse=True):
        source = source[:start] + REDACTED + source[end:]

    return source.decode("utf-8")
