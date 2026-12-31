
import os
import re


# --------------------------------------------------
# SCANNING LIMITS
# --------------------------------------------------

MAX_FILES = 500
MAX_FILE_SIZE = 2 * 1024 * 1024
MAX_LINES = 10000

TEXT_EXTENSIONS = {
    ".txt", ".conf", ".cfg", ".ini", ".env",
    ".json", ".xml", ".yaml", ".yml",
    ".sh", ".py", ".properties", ".log",
    ".service", ".config", ".php", ".js"
}


# --------------------------------------------------
# DETECTION PATTERNS
# --------------------------------------------------

ASSIGNMENT_VALUE = r"""(?:"([^"\r\n]{1,500})"|'([^'\r\n]{1,500})'|([^\s"'`,;}{]{1,500}))"""

SECRET_PATTERNS = [
    {
        "type": "Password",
        "pattern": re.compile(
            r"(?i)\b(?:password|passwd|pwd)\b\s*[:=]\s*" + ASSIGNMENT_VALUE
        ),
        "minimum_length": 8
    },
    {
        "type": "API Key",
        "pattern": re.compile(
            r"(?i)\b(?:api[_-]?key|apikey)\b\s*[:=]\s*" + ASSIGNMENT_VALUE
        ),
        "minimum_length": 12
    },
    {
        "type": "Access Token",
        "pattern": re.compile(
            r"(?i)\b(?:access[_-]?token|auth[_-]?token|bearer[_-]?token)\b\s*[:=]\s*" + ASSIGNMENT_VALUE
        ),
        "minimum_length": 12
    },
    {
        "type": "Secret Key",
        "pattern": re.compile(
            r"(?i)\b(?:secret[_-]?key|client[_-]?secret)\b\s*[:=]\s*" + ASSIGNMENT_VALUE
        ),
        "minimum_length": 8
    },
    {
        "type": "Database Credential",
        "pattern": re.compile(
            r"(?i)\b(?:mongodb|mysql|postgres(?:ql)?|redis)://[^:\s]+:([^@\s]+)@"
        ),
        "minimum_length": 6
    },
    {
        "type": "AWS Access Key ID",
        "pattern": re.compile(r"\b(?:AKIA|ASIA)[A-Z0-9]{16}\b"),
        "minimum_length": 20
    },
    {
        "type": "Private Key",
        "pattern": re.compile(
            r"-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----",
            re.IGNORECASE
        ),
        "minimum_length": 10
    }
]


# --------------------------------------------------
# FALSE-POSITIVE FILTERS
# --------------------------------------------------

PLACEHOLDERS = {
    "changeme", "change_me", "your_password",
    "your_api_key", "example", "test_only",
    "placeholder", "dummy", "sample",
    "replace_me", "your_secret", "your_token",
    "password", "admin", "123456", "12345678",
    "null", "none", "undefined", "default",
    "secret", "token", "api_key", "password123",
    "********", "xxxxxxxx"
}

DYNAMIC_VALUE_PREFIXES = (
    "$", "${", "%", "@", "(", "{",
    "this.", "self.", "process.",
    "document.", "window.", "event.",
    "request.", "config.", "settings.",
    "get_", "get(", "str(", "int("
)

UI_CONTEXT_PATTERNS = [
    re.compile(r"""(?i)\btype\s*[:=]\s*["']password["']"""),
    re.compile(r"""(?i)\b(?:placeholder|label|title)\s*[:=]"""),
    re.compile(r"""(?i)\bautocomplete\s*[:=]"""),
]

NON_SECRET_VALUES = {
    "true", "false", "on", "off", "yes", "no",
    "required", "disabled", "enabled",
    "input", "text", "password", "string",
    "undefined", "null", "none"
}


def is_placeholder(value):
    value = value.strip().strip("\"'").strip()
    normalized = value.lower()

    if not normalized:
        return True

    if normalized in PLACEHOLDERS:
        return True

    if normalized in NON_SECRET_VALUES:
        return True

    if normalized.startswith("your_"):
        return True

    if normalized.startswith(DYNAMIC_VALUE_PREFIXES):
        return True

    if normalized.startswith("<") and normalized.endswith(">"):
        return True

    if normalized.startswith("[") and normalized.endswith("]"):
        return True

    if normalized.startswith("{{") or normalized.endswith("}}"):
        return True

    return False


def looks_like_variable(value):
    value = value.strip()

    # Ignore function calls and object/property references.
    if re.match(r"^[A-Za-z_][A-Za-z0-9_]*\s*\(", value):
        return True

    if re.match(
        r"^(?:this|self|process|document|window|event|request|config|settings)\.",
        value,
        re.IGNORECASE
    ):
        return True

    if value in ("_", "None", "True", "False"):
        return True

    return False


# --------------------------------------------------
# REDACTION
# --------------------------------------------------

def redact_value(value):
    if not value:
        return "[REDACTED]"

    if len(value) <= 4:
        return "[REDACTED]"

    return value[:2] + "*" * min(len(value) - 2, 12)


# --------------------------------------------------
# FILE READING
# --------------------------------------------------

def read_text_file(filepath):
    try:
        with open(filepath, "rb") as file:
            content = file.read(MAX_FILE_SIZE + 1)

        if len(content) > MAX_FILE_SIZE:
            return None

        return content.decode("utf-8", errors="replace")

    except (OSError, PermissionError):
        return None


# --------------------------------------------------
# LINE SCANNING
# --------------------------------------------------

def scan_line(line):
    findings = []

    # Ignore obvious UI-only password input declarations.
    if any(pattern.search(line) for pattern in UI_CONTEXT_PATTERNS):
        return findings

    for item in SECRET_PATTERNS:
        pattern = item["pattern"]

        for match in pattern.finditer(line):

            if item["type"] == "AWS Access Key ID":
                detected_value = match.group(0)

            elif item["type"] == "Private Key":
                detected_value = match.group(0)

            elif item["type"] == "Database Credential":
                detected_value = match.group(1)

            else:
                detected_value = next(
                    (group for group in match.groups() if group),
                    ""
                )

            detected_value = detected_value.strip()

            if is_placeholder(detected_value):
                continue

            if len(detected_value) < item["minimum_length"]:
                continue

            if item["type"] in {
                "Password", "API Key", "Access Token", "Secret Key"
            } and looks_like_variable(detected_value):
                continue

            findings.append({
                "type": item["type"],
                "evidence": redact_value(detected_value),
                "description": (
                    "Potential hardcoded sensitive value detected. "
                    "The value is masked. Manual verification is required "
                    "to determine whether it is an active credential."
                )
            })

    return findings


# --------------------------------------------------
# MAIN SECRET DETECTION
# --------------------------------------------------

def detect_secrets(firmware_folder):

    findings = []
    scanned_files = 0
    scanned_lines = 0
    seen = set()

    for root, directories, filenames in os.walk(firmware_folder):

        directories[:] = [
            directory for directory in directories
            if not os.path.islink(os.path.join(root, directory))
        ]

        for filename in filenames:

            if scanned_files >= MAX_FILES:
                break

            filepath = os.path.join(root, filename)

            try:
                if os.path.islink(filepath):
                    continue

                if not os.path.isfile(filepath):
                    continue

                extension = os.path.splitext(filename)[1].lower()

                if extension not in TEXT_EXTENSIONS:
                    continue

                if os.path.getsize(filepath) > MAX_FILE_SIZE:
                    continue

                content = read_text_file(filepath)

                if content is None:
                    continue

            except OSError:
                continue

            scanned_files += 1

            relative_path = os.path.relpath(
                filepath, firmware_folder
            ).replace("\\", "/")

            for line_number, line in enumerate(
                content.splitlines()[:MAX_LINES],
                start=1
            ):

                scanned_lines += 1

                if len(line) > 10000:
                    continue

                for item in scan_line(line):

                    unique_key = (
                        relative_path,
                        line_number,
                        item["type"],
                        item["evidence"]
                    )

                    if unique_key in seen:
                        continue

                    seen.add(unique_key)

                    findings.append({
                        "type": item["type"],
                        "file": relative_path,
                        "line": line_number,
                        "evidence": item["evidence"],
                        "description": item["description"],
                        "severity": "Review Required"
                    })

        if scanned_files >= MAX_FILES:
            break

    return {
        "scanned_files": scanned_files,
        "scanned_lines": scanned_lines,
        "findings_count": len(findings),
        "findings": findings
    }
