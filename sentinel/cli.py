import sys
import json

from sentinel.scanner import find_python_files
from sentinel.analyzer import analyze_file


def show_help():
    print("SentinelAI - AI-powered security scanner")
    print()
    print("Usage:")
    print("  python main.py scan <target>")
    print()
    print("Commands:")
    print("  scan    Scan a Python project for vulnerabilities")


def main():
    if len(sys.argv) == 1:
        show_help()
        return

    if sys.argv[1] in ["--help", "-h"]:
        show_help()
        return

    if len(sys.argv) < 3:
        show_help()
        return

    command = sys.argv[1]
    target = sys.argv[2]

    if command != "scan":
        print(f"Unknown command: {command}")
        return

    try:
        files = find_python_files(target)
    except FileNotFoundError as error:
        print(f"Error: {error}")
        return

    for file in files:
        analyze_file(file)

    all_findings = []

    for file in files:
        findings = analyze_file(file)
        all_findings.extend(findings)

        if len(sys.argv) == 5 and sys.argv[3] == "--format" and sys.argv[4] == "json":
            print(json.dumps(all_findings))
        elif len(sys.argv) > 3:
            print("Invalid format")
        else:
            for finding in all_findings:
                print(f"[{finding['rule_id']}] {finding['file']}:{finding['line']} - Hardcoded secret: {finding['variable']}")