import os
import re

# --------------------------------------------------
# SCANNING LIMITS
# --------------------------------------------------

MAX_FILES = 1500
MAX_FILE_SIZE = 2 * 1024 * 1024
MAX_LINES = 10000

TEXT_EXTENSIONS = {
    ".txt", ".conf", ".cfg", ".ini", ".log",
    ".version", ".release", ".json", ".xml",
    ".yaml", ".yml", ".sh", ".service",
    ".list", ".manifest", ".mk", ".h",
    ".c", ".cpp", ".py", ".properties"
}


# --------------------------------------------------
# TEXT-BASED COMPONENT PATTERNS
# --------------------------------------------------

COMPONENT_PATTERNS = {
    "OpenSSL": [
        re.compile(
            r"\bOpenSSL\s+(\d+\.\d+(?:\.\d+)?[a-z]?)",
            re.IGNORECASE
        ),
        re.compile(
            r"\bopenssl[-_ ](\d+\.\d+(?:\.\d+)?[a-z]?)",
            re.IGNORECASE
        )
    ],

    "BusyBox": [
        re.compile(
            r"\bBusyBox\s+v?(\d+\.\d+(?:\.\d+)+)",
            re.IGNORECASE
        ),
        re.compile(
            r"\bbusybox[-_ ](\d+\.\d+(?:\.\d+)+)",
            re.IGNORECASE
        )
    ],

    "Dropbear": [
        re.compile(
            r"\bDropbear\s+v?(\d{4}\.\d+(?:p\d+)?)",
            re.IGNORECASE
        ),
        re.compile(
            r"\bdropbear[-_ ](\d{4}\.\d+(?:p\d+)?)",
            re.IGNORECASE
        )
    ],

    "Linux Kernel": [
        re.compile(
            r"\bLinux version\s+(\d+\.\d+(?:\.\d+)?(?:[-+][\w.-]+)?)",
            re.IGNORECASE
        ),
        re.compile(
            r"\bkernel[-_ ](\d+\.\d+(?:\.\d+)?(?:[-+][\w.-]+)?)",
            re.IGNORECASE
        )
    ],

    "Dnsmasq": [
        re.compile(
            r"\bDnsmasq\s+version\s+(\d+\.\d+(?:\.\d+)?)",
            re.IGNORECASE
        ),
        re.compile(
            r"\bdnsmasq[-_ ](\d+\.\d+(?:\.\d+)?)",
            re.IGNORECASE
        )
    ]
}


# --------------------------------------------------
# PACKAGE NAME MAPPING
# --------------------------------------------------

def identify_package(package_name):

    name = package_name.strip().lower()

    if name == "busybox":
        return "BusyBox"

    if name.startswith("dropbear"):
        return "Dropbear"

    if name == "dnsmasq" or name.startswith("dnsmasq-"):
        return "Dnsmasq"

    if name == "openssl" or re.fullmatch(
        r"libopenssl\d*", name
    ):
        return "OpenSSL"

    if name == "kernel":
        return "Linux Kernel"

    return None


# --------------------------------------------------
# FILE READING
# --------------------------------------------------

def is_text_file(filename):

    extension = os.path.splitext(filename)[1].lower()

    return extension in TEXT_EXTENSIONS


def read_text_file(filepath):

    try:
        with open(filepath, "rb") as file:
            content = file.read(MAX_FILE_SIZE + 1)

        if len(content) > MAX_FILE_SIZE:
            return None

        return content.decode(
            "utf-8",
            errors="replace"
        )

    except OSError:
        return None


# --------------------------------------------------
# FIND TEXT-BASED COMPONENT MATCHES
# --------------------------------------------------

def find_component_matches(line):

    matches = []

    for component, patterns in COMPONENT_PATTERNS.items():

        for pattern in patterns:

            match = pattern.search(line)

            if match:
                matches.append({
                    "component": component,
                    "version": match.group(1),
                    "evidence": line.strip()[:250]
                })

                break

    return matches


# --------------------------------------------------
# OPKG PACKAGE DATABASE PARSER
# --------------------------------------------------

def parse_opkg_database(content, relative_path):

    findings = []

    # OpenWrt opkg database uses blank-line-separated
    # package records.

    records = re.split(r"\n\s*\n", content)

    for record in records:

        package_name = None
        package_version = None
        package_status = ""

        for line in record.splitlines():

            if line.startswith("Package:"):
                package_name = line.split(":", 1)[1].strip()

            elif line.startswith("Version:"):
                package_version = line.split(":", 1)[1].strip()

            elif line.startswith("Status:"):
                package_status = line.split(":", 1)[1].strip()

        if not package_name or not package_version:
            continue

        # Only count packages recorded as installed.
        if "installed" not in package_status.lower():
            continue

        component = identify_package(package_name)

        if not component:
            continue

        findings.append({
            "component": component,
            "version": package_version,
            "file": relative_path,
            "line": 0,
            "evidence": (
                "Installed package: "
                + package_name
                + "; Version: "
                + package_version
                + "; Status: "
                + package_status
            )[:250],
            "detection_method": "OpenWrt opkg package metadata",
            "confidence": "High"
        })

    return findings


# --------------------------------------------------
# APK PACKAGE DATABASE PARSER
# --------------------------------------------------

def parse_apk_database(content, relative_path):

    findings = []

    package_name = None
    package_version = None

    def save_record():

        if not package_name or not package_version:
            return None

        component = identify_package(package_name)

        if not component:
            return None

        return {
            "component": component,
            "version": package_version,
            "file": relative_path,
            "line": 0,
            "evidence": (
                "Installed APK package: "
                + package_name
                + "; Version: "
                + package_version
            )[:250],
            "detection_method": "APK installed package metadata",
            "confidence": "High"
        }

    for line in content.splitlines():

        if line.startswith("P:"):

            result = save_record()

            if result:
                findings.append(result)

            package_name = line[2:].strip()
            package_version = None

        elif line.startswith("V:"):

            package_version = line[2:].strip()

    result = save_record()

    if result:
        findings.append(result)

    return findings


# --------------------------------------------------
# MAIN COMPONENT DETECTION
# --------------------------------------------------

def detect_components(firmware_folder):

    findings = []

    scanned_files = 0
    scanned_lines = 0

    seen = set()

    for root, directories, filenames in os.walk(
        firmware_folder
    ):

        directories[:] = [
            directory
            for directory in directories
            if not os.path.islink(
                os.path.join(root, directory)
            )
        ]

        for filename in filenames:

            if scanned_files >= MAX_FILES:
                break

            filepath = os.path.join(root, filename)

            if os.path.islink(filepath):
                continue

            if not os.path.isfile(filepath):
                continue

            try:
                if os.path.getsize(filepath) > MAX_FILE_SIZE:
                    continue
            except OSError:
                continue

            relative_path = os.path.relpath(
                filepath,
                firmware_folder
            ).replace("\\", "/")

            # ------------------------------------------
            # OPKG DATABASE
            # ------------------------------------------

            if filename.lower() == "status":

                content = read_text_file(filepath)

                if content is not None:

                    scanned_files += 1

                    metadata_findings = parse_opkg_database(
                        content,
                        relative_path
                    )

                    for item in metadata_findings:

                        key = (
                            item["component"],
                            item["version"],
                            item["file"],
                            item["detection_method"]
                        )

                        if key not in seen:
                            seen.add(key)
                            findings.append(item)

                continue

            # ------------------------------------------
            # APK DATABASE
            # ------------------------------------------

            if filename.lower() == "installed":

                if "/apk/db/" in relative_path.lower():

                    content = read_text_file(filepath)

                    if content is not None:

                        scanned_files += 1

                        metadata_findings = parse_apk_database(
                            content,
                            relative_path
                        )

                        for item in metadata_findings:

                            key = (
                                item["component"],
                                item["version"],
                                item["file"],
                                item["detection_method"]
                            )

                            if key not in seen:
                                seen.add(key)
                                findings.append(item)

                continue

            # ------------------------------------------
            # TEXT-BASED DETECTION
            # ------------------------------------------

            if not is_text_file(filename):
                continue

            content = read_text_file(filepath)

            if content is None:
                continue

            scanned_files += 1

            for line_number, line in enumerate(
                content.splitlines(),
                start=1
            ):

                scanned_lines += 1

                if scanned_lines > MAX_LINES:
                    break

                if len(line) > 5000:
                    continue

                matches = find_component_matches(line)

                for match in matches:

                    item = {
                        "component": match["component"],
                        "version": match["version"],
                        "file": relative_path,
                        "line": line_number,
                        "evidence": match["evidence"],
                        "detection_method": "Text-based version evidence",
                        "confidence": "Observed"
                    }

                    key = (
                        item["component"],
                        item["version"],
                        item["file"],
                        item["line"]
                    )

                    if key not in seen:
                        seen.add(key)
                        findings.append(item)

            if scanned_lines > MAX_LINES:
                break

        if scanned_files >= MAX_FILES:
            break

        if scanned_lines > MAX_LINES:
            break

    unique_components = {
        (item["component"], item["version"])
        for item in findings
    }

    return {
        "scanned_files": scanned_files,
        "scanned_lines": scanned_lines,
        "components_count": len(unique_components),
        "findings_count": len(findings),
        "components": findings
    }