import os
import tempfile

from firmware_signature_scanner import scan_firmware_signatures

with tempfile.TemporaryDirectory() as temp:

    firmware = os.path.join(temp, "sample_firmware.bin")

    # Controlled test image containing recognised signatures.
    with open(firmware, "wb") as f:
        f.write(b"\x00" * 128)
        f.write(b"hsqs")
        f.write(b"\x00" * 100)
        f.write(b"\x7fELF")
        f.write(b"\x00" * 100)
        f.write(b"\x27\x05\x19\x56")

    result = scan_firmware_signatures(firmware)

    print("FIRMWARE SIGNATURE TEST")
    print("Status:", result["status"])
    print("File:", result["filename"])
    print("SHA-256:", result["sha256"])
    print("Signatures found:", result["signatures_found"])

    for finding in result["findings"]:
        print(
            finding["signature"],
            "| Offset:", finding["offset_hex"],
            "| Type:", finding["detection_type"]
        )

    assert result["signatures_found"] >= 3
    assert result["status"] == "Completed"

    print("ALL SIGNATURE TESTS PASSED")