from dataclasses import dataclass


@dataclass(frozen=True)
class SecurityRule:

    rule_id: str
    title: str
    severity: str
    confidence: str
    secure_code_example: str


RULES = {
    "S001": SecurityRule(
        rule_id="S001",
        title="Hardcoded secret",
        severity="HIGH",
        confidence="MEDIUM",
        secure_code_example=(
            "import os\n\n"
            'api_key = os.getenv("API_KEY")\n'
            "if not api_key:\n"
            '    raise ValueError("API_KEY is not configured")\n'
            "# Never print or log credentials."
        ),
    ),

    "S002": SecurityRule(
        rule_id="S002",
        title="Unsafe eval usage",
        severity="HIGH",
        confidence="MEDIUM",
        secure_code_example=(
            "import json\n\n"
            "data = json.loads(user_input)"
        ),
    ),

    "S003": SecurityRule(
        rule_id="S003",
        title="Unsafe exec usage",
        severity="HIGH",
        confidence="MEDIUM",
        secure_code_example=(
            "def greet():\n"
            '    return "Hello"\n\n'
            'actions = {"greet": greet}\n'
            "if action in actions:\n"
            "    result = actions[action]()"
        ),
    ),

    "S004": SecurityRule(
        rule_id="S004",
        title="Shell command injection risk",
        severity="HIGH",
        confidence="MEDIUM",
        secure_code_example=(
            "import subprocess\n\n"
            "subprocess.run(\n"
            '    ["git", "status"],\n'
            "    shell=False,\n"
            "    check=True,\n"
            ")"
        ),
    ),

    "S005": SecurityRule(
        rule_id="S005",
        title="Insecure deserialization",
        severity="HIGH",
        confidence="MEDIUM",
        secure_code_example=(
            "import json\n\n"
            "data = json.loads(serialized_data)"
        ),
    ),

    "S006": SecurityRule(
        rule_id="S006",
        title="Weak cryptographic hash",
        severity="MEDIUM",
        confidence="MEDIUM",
        secure_code_example=(
            "import hashlib\n\n"
            "digest = hashlib.sha256(data).hexdigest()\n"
            "# For password storage, use Argon2id instead."
        ),
    ),

    "S007": SecurityRule(
        rule_id="S007",
        title="SQL injection risk",
        severity="HIGH",
        confidence="MEDIUM",
        secure_code_example=(
            "cursor.execute(\n"
            '    "SELECT * FROM users WHERE id = ?",\n'
            "    (user_id,),\n"
            ")"
        ),
    ),
}