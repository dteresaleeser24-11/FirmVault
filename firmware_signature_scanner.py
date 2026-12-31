
import os
import hashlib
from datetime import datetime, timezone

CHUNK_SIZE = 1024 * 1024

# Recognised embedded firmware and filesystem signatures.
SIGNATURES = [
    {
        "name": "SquashFS",
        "magic": b"hsqs",
        "offset": 0,
        "description": "SquashFS little-endian filesystem"
    },
    {
        "name": "SquashFS",
        "magic": b"sqsh",
        "offset": 0,
        "description": "SquashFS alternative signature"
    },
    {
        "name": "CRAMFS",
        "magic": b"\x45\x3d\xcd\x28",
        "offset": 0,
        "description": "Compressed ROM filesystem"
    },
    {
        "name": "UBIFS",
        "magic": b"\x31\x18\x10\x06",
        "offset": 0,
        "description": "UBIFS node magic"
    },
    {
        "name": "JFFS2",
        "magic": b"\x85\x19",
        "offset": 0,
        "description": "JFFS2 node magic"
    },
    {
        "name": "U-Boot uImage",
        "magic": b"\x27\x05\x19\x56",
        "offset": 0,
        "description": "U-Boot legacy image header"
    },
    {
        "name": "Android sparse image",
        "magic": b"\x3a\xff\x26\xed",
        "offset": 0,
        "description": "Android sparse image header"
    },
    {
        "name": "ELF executable",
        "magic": b"\x7fELF",
        "offset": 0,
        "description": "Executable and Linkable Format"
    }
]


def calculate_file_hash(filepath):
    digest = hashlib.sha256()

    with open(filepath, "rb") as file:
        while True:
            chunk = file.read(CHUNK_SIZE)
            if not chunk:
                break
            digest.update(chunk)

    return digest.hexdigest()


def scan_firmware_signatures(filepath):
    if not os.path.isfile(filepath):
        raise FileNotFoundError("Firmware file not found.")

    file_size = os.path.getsize(filepath)
    findings = []
    sha256 = calculate_file_hash(filepath)

    # Check file-start signatures.
    with open(filepath, "rb") as file:
        header = file.read(64)

    for signature in SIGNATURES:
        magic = signature["magic"]

        if header.startswith(magic):
            findings.append({
                "signature": signature["name"],
                "description": signature["description"],
                "offset": 0,
                "offset_hex": "0x0",
                "evidence": magic.hex(" "),
                "detection_type": "Header signature",
                "confidence": "High"
            })

    # Search for embedded filesystem signatures.
    max_findings = 1000
    overlap = 32

    with open(filepath, "rb") as file:
        position = 0
        previous_tail = b""

        while True:
            chunk = file.read(CHUNK_SIZE)

            if not chunk:
                break

            data = previous_tail + chunk
            base_offset = position - len(previous_tail)

            for signature in SIGNATURES:
                magic = signature["magic"]


                search_position = 0

                while True:
                    found = data.find(magic, search_position)

                    if found == -1:
                        break

                    absolute_offset = base_offset + found

                    # Avoid duplicate findings at chunk boundaries.
                    if not any(
                        item["offset"] == absolute_offset
                        and item["signature"] == signature["name"]
                        for item in findings
                    ):
                        findings.append({
                            "signature": signature["name"],
                            "description": signature["description"],
                            "offset": absolute_offset,
                            "offset_hex": hex(absolute_offset),
                            "evidence": magic.hex(" "),
                            "detection_type": "Embedded signature",
                            "confidence": "Medium"
                        })

                    if len(findings) >= max_findings:
                        break

                    search_position = found + 1

                if len(findings) >= max_findings:
                    break

            if len(findings) >= max_findings:
                break

            position += len(chunk)

            previous_tail = data[-overlap:]

    findings.sort(key=lambda item: item["offset"])

    return {
        "filename": os.path.basename(filepath),
        "file_size": file_size,
        "sha256": sha256,
        "scan_timestamp": datetime.now(timezone.utc).isoformat(),
        "signatures_found": len(findings),
        "findings": findings,
        "status": "Completed",
        "warning": (
            "Signature identification is preliminary evidence. "
            "It does not prove successful filesystem extraction "
            "or firmware vulnerability."
        )
    }
