import sys
import json

from sentinel.engine import HybridAnalysisEngine
from sentinel.rules import RULES


def show_help():

    print("SentinelAI - AI-powered security scanner")
    print()

    print("Usage:")
    print("  python main.py scan <target> [options]")
    print()

    print("Commands:")
    print("  scan    Scan a Python project for vulnerabilities")
    print()

    print("Options:")
    print("  --ai           Enable AI security analysis")
    print("  --format json  Output results in JSON format")
    print("  --help, -h     Show help")


def parse_options(options: list[str]) -> tuple[bool, str]:

    use_ai = False
    output_format = "text"

    index = 0

    while index < len(options):

        option = options[index]

        if option == "--ai":

            use_ai = True
            index += 1

        elif option == "--format":

            if index + 1 >= len(options):
                raise ValueError("Invalid format")

            output_format = options[index + 1]

            if output_format not in ("text", "json"):
                raise ValueError("Invalid format")

            index += 2

        else:
            raise ValueError("Invalid format")

    return use_ai, output_format


def print_findings(findings: list[dict]):

    if not findings:
        print("No vulnerabilities found.")
        return

    for finding in findings:

        rule = RULES[finding["rule_id"]]

        print(
            f"[{finding['rule_id']}] "
            f"{finding['file']}:{finding['line']} - "
            f"{rule.title}: {finding['variable']}"
        )

        print(f"  Severity: {finding['severity']}")
        print(f"  Confidence: {finding['confidence']}")

        analysis = finding.get("ai_analysis")

        if analysis is not None:

            print("  AI Analysis:")
            print(f"    Title: {analysis['title']}")
            print(f"    Severity: {analysis['severity']}")
            print(f"    Confidence: {analysis['confidence']}")
            print(f"    Explanation: {analysis['explanation']}")
            print(f"    Impact: {analysis['impact']}")
            print(
                f"    Recommendation: "
                f"{analysis['recommendation']}"
            )
            print("    Secure Code Example:")
            print(analysis["secure_code_example"])

        elif finding.get("ai_status") == "unavailable":

            print("  AI analysis unavailable.")

        print()


def main():

    if len(sys.argv) == 1:
        show_help()
        return

    if sys.argv[1] in ("--help", "-h"):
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

        use_ai, output_format = parse_options(
            sys.argv[3:]
        )

    except ValueError as error:

        print(str(error))
        return

    engine = HybridAnalysisEngine()

    try:

        findings = engine.scan(
            target,
            use_ai=use_ai,
        )

    except FileNotFoundError as error:

        print(f"Error: {error}")
        return

    if output_format == "json":

        print(json.dumps(findings, indent=2))

    else:

        print_findings(findings)