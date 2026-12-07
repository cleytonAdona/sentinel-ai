from pathlib import Path

IGNORED_DIRECTORIES = {
    ".git",
    ".venv",
    "venv",
    "__pycache__",
    "node_modules",
    "dist",
    "build",
}

def find_python_files(target: str) -> list[Path]:
    path = Path(target)

    if not path.exists():
        raise FileNotFoundError(f"Target not found: {target}")

    if path.is_file():
        return [path] if path.suffix == ".py" else []

    return [
         file for file in path.rglob("*.py") if not any(part in IGNORED_DIRECTORIES for part in file.parts)
    ]