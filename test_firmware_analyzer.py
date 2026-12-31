import os
import tempfile
import tarfile
import gzip
import lzma

from firmware_analyzer import analyze_firmware, calculate_sha256

with tempfile.TemporaryDirectory() as temp:
    sample = os.path.join(temp, "sample.txt")

    with open(sample, "w", encoding="utf-8") as f:
        f.write("FirmVault extraction test successful")

    expected_hash = calculate_sha256(sample)

    # Create TAR archive
    tar_file = os.path.join(temp, "test.tar")
    with tarfile.open(tar_file, "w") as archive:
        archive.add(sample, arcname="etc/sample.txt")

    # Create GZIP archive
    gzip_file = os.path.join(temp, "test.txt.gz")
    with open(sample, "rb") as source:
        with gzip.open(gzip_file, "wb") as archive:
            archive.write(source.read())

    # Create XZ archive
    xz_file = os.path.join(temp, "test.txt.xz")
    with open(sample, "rb") as source:
        with lzma.open(xz_file, "wb") as archive:
            archive.write(source.read())

    tests = [
        (tar_file, "TAR"),
        (gzip_file, "GZIP"),
        (xz_file, "XZ")
    ]

    for archive_file, archive_type in tests:
        output = os.path.join(temp, archive_type)

        result = analyze_firmware(archive_file, output)

        assert result["firmware_type"] == archive_type, result

        extracted_files = []

        for root, dirs, files in os.walk(output):
            for filename in files:
                extracted_files.append(os.path.join(root, filename))

        assert extracted_files, f"{archive_type}: No extracted files"

        matching_hash = any(
            calculate_sha256(path) == expected_hash
            for path in extracted_files
        )

        assert matching_hash, f"{archive_type}: Extracted content mismatch"

        print(archive_type, "TEST PASSED")
        print("Extracted files:", len(extracted_files))

print("ALL TESTS PASSED")