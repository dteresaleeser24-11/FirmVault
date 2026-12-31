import os
import re
import stat
import gzip
import lzma
import tarfile
import zipfile
import hashlib
import shutil
import tempfile

from firmware_signature_scanner import scan_firmware_signatures

try:
    import py7zr
except ImportError:
    py7zr = None

try:
    import magic
except ImportError:
    magic = None


# --------------------------------------------------
# SECURITY LIMITS
# --------------------------------------------------

MAX_FILES = 2000
MAX_EXTRACTED_SIZE = 200 * 1024 * 1024  # 200 MB total
MAX_SINGLE_FILE_SIZE = 50 * 1024 * 1024  # 50 MB per file
CHUNK_SIZE = 64 * 1024


# --------------------------------------------------
# HASH CALCULATION
# --------------------------------------------------

def calculate_sha256(filepath):
    sha256 = hashlib.sha256()

    with open(filepath, "rb") as file:
        while True:
            chunk = file.read(CHUNK_SIZE)
            if not chunk:
                break
            sha256.update(chunk)

    return sha256.hexdigest()


# --------------------------------------------------
# SAFE PATH VALIDATION
# --------------------------------------------------

def safe_destination(base_folder, archive_name):
    if not archive_name or "\x00" in archive_name:
        return None

    name = archive_name.replace("\\", "/")

    # Reject absolute paths and Windows drive paths.
    if name.startswith("/") or re.match(r"^[a-zA-Z]:", name):
        return None

    # Ignore harmless current-directory entries.
    parts = [
        part for part in name.split("/")
        if part not in ("", ".")
    ]

    # Reject directory traversal.
    if not parts or any(part == ".." for part in parts):
        return None

    if ":" in parts[0]:
        return None

    destination = os.path.abspath(
        os.path.join(base_folder, *parts)
    )

    base = os.path.abspath(base_folder)

    try:
        if os.path.commonpath([base, destination]) != base:
            return None
    except ValueError:
        return None

    return destination
    if not archive_name or "\x00" in archive_name:
        return None

    name = archive_name.replace("\\", "/")

    if name.startswith("/") or re.match(r"^[a-zA-Z]:", name):
        return None

    parts = name.split("/")

    if any(part in ("", ".", "..") for part in parts):
        return None

    if ":" in parts[0]:
        return None

    destination = os.path.abspath(os.path.join(base_folder, *parts))
    base = os.path.abspath(base_folder)

    try:
        if os.path.commonpath([base, destination]) != base:
            return None
    except ValueError:
        return None

    return destination


# --------------------------------------------------
# LIMITED FILE WRITING
# --------------------------------------------------

def write_limited(source, destination, size_limit, total_state):
    written = 0
    os.makedirs(os.path.dirname(destination), exist_ok=True)

    with open(destination, "wb") as output:
        while True:
            chunk = source.read(CHUNK_SIZE)
            if not chunk:
                break

            written += len(chunk)
            total_state["size"] += len(chunk)

            if written > size_limit:
                raise ValueError("A file exceeded the extraction size limit.")

            if total_state["size"] > MAX_EXTRACTED_SIZE:
                raise ValueError("Total extracted firmware size exceeded the limit.")

            output.write(chunk)

    return written


# --------------------------------------------------
# EXTRACTED FILE INFORMATION
# --------------------------------------------------

def collect_file_information(output_folder):
    files = []

    for root, directories, filenames in os.walk(output_folder):
        directories[:] = [
            directory for directory in directories
            if not os.path.islink(os.path.join(root, directory))
        ]

        for filename in filenames:
            filepath = os.path.join(root, filename)

            if os.path.islink(filepath) or not os.path.isfile(filepath):
                continue

            relative_path = os.path.relpath(
                filepath, output_folder
            ).replace("\\", "/")

            files.append({
                "filename": filename,
                "path": relative_path,
                "size": os.path.getsize(filepath)
            })

            if len(files) >= MAX_FILES:
                return files

    return files


# --------------------------------------------------
# ZIP EXTRACTION
# --------------------------------------------------

def extract_zip(filepath, output_folder, state):
    extracted_count = 0

    with zipfile.ZipFile(filepath, "r") as archive:
        for member in archive.infolist():
            if member.is_dir():
                continue

            if extracted_count >= MAX_FILES:
                break

            if member.file_size > MAX_SINGLE_FILE_SIZE:
                continue

            unix_mode = member.external_attr >> 16
            if stat.S_ISLNK(unix_mode):
                continue

            destination = safe_destination(output_folder, member.filename)
            if destination is None:
                continue

            with archive.open(member, "r") as source:
                write_limited(
                    source, destination, MAX_SINGLE_FILE_SIZE, state
                )

            extracted_count += 1

    return extracted_count


# --------------------------------------------------
# TAR EXTRACTION
# --------------------------------------------------

def extract_tar(filepath, output_folder, state):
    extracted_count = 0

    with tarfile.open(filepath, "r:*") as archive:
        for member in archive:
            if extracted_count >= MAX_FILES:
                break

            if not member.isfile() or member.size > MAX_SINGLE_FILE_SIZE:
                continue

            destination = safe_destination(output_folder, member.name)
            if destination is None:
                continue

            source = archive.extractfile(member)
            if source is None:
                continue

            with source:
                write_limited(
                    source, destination, MAX_SINGLE_FILE_SIZE, state
                )

            extracted_count += 1

    return extracted_count


# --------------------------------------------------
# 7Z EXTRACTION
# --------------------------------------------------

def extract_7z(filepath, output_folder, state):
    if py7zr is None:
        raise ValueError(
            "7Z archive detected, but py7zr is not installed in this environment."
        )

    extracted_count = 0

    # Extract into a temporary staging folder first. Only validated regular
    # files are copied into the analysis folder.
    with tempfile.TemporaryDirectory(prefix="firmvault_7z_") as staging:
        with py7zr.SevenZipFile(filepath, mode="r") as archive:
            members = archive.list()
            selected_names = []

            for member in members:
                if getattr(member, "is_directory", False):
                    continue

                name = getattr(member, "filename", None)
                if not name or safe_destination(staging, name) is None:
                    continue

                size = getattr(member, "uncompressed", None)
                if size is None or size < 0 or size > MAX_SINGLE_FILE_SIZE:
                    continue

                if extracted_count + len(selected_names) >= MAX_FILES:
                    break

                if state["size"] + sum(
                    getattr(item, "uncompressed", 0)
                    for item in members
                    if getattr(item, "filename", None) in selected_names
                ) + size > MAX_EXTRACTED_SIZE:
                    continue

                selected_names.append(name)

            if not selected_names:
                return 0

            archive.extract(path=staging, targets=selected_names)

        # Validate extracted staging contents again before copying them.
        for root, directories, filenames in os.walk(staging):
            directories[:] = [
                d for d in directories
                if not os.path.islink(os.path.join(root, d))
            ]

            for filename in filenames:
                source_path = os.path.join(root, filename)

                if os.path.islink(source_path) or not os.path.isfile(source_path):
                    continue

                relative_path = os.path.relpath(
                    source_path, staging
                ).replace("\\", "/")

                destination = safe_destination(output_folder, relative_path)
                if destination is None:
                    continue

                actual_size = os.path.getsize(source_path)
                if actual_size > MAX_SINGLE_FILE_SIZE:
                    raise ValueError("A 7Z member exceeded the extraction size limit.")

                with open(source_path, "rb") as source:
                    write_limited(
                        source, destination, MAX_SINGLE_FILE_SIZE, state
                    )

                extracted_count += 1
                if extracted_count >= MAX_FILES:
                    return extracted_count

    return extracted_count


# --------------------------------------------------
# GZIP / XZ DECOMPRESSION
# --------------------------------------------------

def decompress_single_file(filepath, output_folder, file_type, state):
    original_name = os.path.basename(filepath)

    if file_type == "GZIP":
        output_name = original_name[:-3] or "decompressed_file"
        opener = gzip.open
    else:
        output_name = original_name[:-3] or "decompressed_file"
        opener = lzma.open

    destination = safe_destination(output_folder, output_name)
    if destination is None:
        raise ValueError("Invalid decompressed filename.")

    with opener(filepath, "rb") as source:
        write_limited(
            source, destination, MAX_SINGLE_FILE_SIZE, state
        )

    return 1


# --------------------------------------------------
# FIRMWARE FORMAT IDENTIFICATION
# --------------------------------------------------

def identify_firmware_type(filepath):
    if zipfile.is_zipfile(filepath):
        return "ZIP"

    if tarfile.is_tarfile(filepath):
        return "TAR"

    with open(filepath, "rb") as file:
        signature = file.read(8)

    if signature.startswith(b"\x1f\x8b"):
        return "GZIP"

    if signature.startswith(b"\xfd7zXZ\x00"):
        return "XZ"

    # 7-Zip signature.
    if signature.startswith(b"\x37\x7a\xbc\xaf\x27\x1c"):
        return "7Z"

    # Use libmagic as an additional signature-based identification method.
    if magic is not None:
        try:
            mime_type = magic.from_file(filepath, mime=True)
            if mime_type in (
                "application/x-7z-compressed",
                "application/x-7z",
            ):
                return "7Z"
            if mime_type in ("application/zip", "application/x-zip-compressed"):
                return "ZIP"
            if mime_type in ("application/x-gzip", "application/gzip"):
                return "GZIP"
            if mime_type in ("application/x-xz",):
                return "XZ"
        except Exception:
            # Extension/signature detection remains available if libmagic fails.
            pass

    extension = os.path.splitext(filepath)[1].lower()

    if extension == ".bin":
        return "BIN"

    if extension == ".img":
        return "IMG"

    return "UNKNOWN"


# --------------------------------------------------
# MAIN FIRMWARE ANALYSIS FUNCTION
# --------------------------------------------------

def analyze_firmware(filepath, output_folder):
    if not os.path.isfile(filepath):
        raise ValueError("Firmware file does not exist.")

    original_size = os.path.getsize(filepath)
    if original_size == 0:
        raise ValueError("Firmware file is empty.")

    os.makedirs(output_folder, exist_ok=True)

    firmware_type = identify_firmware_type(filepath)
    sha256 = calculate_sha256(filepath)

    # Scan the uploaded firmware itself for recognised embedded structures.
    # These are preliminary signature indicators, not proof of extraction
    # success or vulnerability.
    signature_scan = scan_firmware_signatures(filepath)

    state = {"size": 0}
    extracted_count = 0
    extraction_status = "Not extracted"
    extraction_message = ""

    try:
        if firmware_type == "ZIP":
            extracted_count = extract_zip(filepath, output_folder, state)
            extraction_status = "Completed"
            extraction_message = "ZIP archive processed."

        elif firmware_type == "TAR":
            extracted_count = extract_tar(filepath, output_folder, state)
            extraction_status = "Completed"
            extraction_message = "TAR archive processed."

        elif firmware_type == "7Z":
            extracted_count = extract_7z(filepath, output_folder, state)
            extraction_status = "Completed"
            extraction_message = "7Z archive processed with extraction limits."

        elif firmware_type in ("GZIP", "XZ"):
            extracted_count = decompress_single_file(
                filepath, output_folder, firmware_type, state
            )
            extraction_status = "Completed"
            extraction_message = f"{firmware_type} file decompressed."

        else:
            extraction_message = (
                "Raw or unknown firmware format. "
                "Archive extraction was not attempted. "
                "BIN/IMG filesystem unpacking is not yet supported."
            )

    except (
        OSError,
        EOFError,
        ValueError,
        zipfile.BadZipFile,
        tarfile.TarError,
        lzma.LZMAError,
    ) as error:
        shutil.rmtree(output_folder, ignore_errors=True)
        os.makedirs(output_folder, exist_ok=True)
        raise ValueError(f"Firmware extraction failed: {error}") from error

    extracted_files = collect_file_information(output_folder)

    return {
        "filename": os.path.basename(filepath),
        "original_size": original_size,
        "sha256": sha256,
        "firmware_type": firmware_type,
        "extraction_status": extraction_status,
        "extraction_message": extraction_message,
        "extracted_size": state["size"],
        "extracted_file_count": len(extracted_files),
        "file_count": len(extracted_files),
        "files": extracted_files,
        "signature_scan": signature_scan,
        "signature_findings": signature_scan["findings"],
        "signature_count": signature_scan["signatures_found"]
    }
