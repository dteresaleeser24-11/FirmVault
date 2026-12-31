import os
import uuid
import shutil
import traceback
import json
from io import BytesIO
from datetime import datetime
from xml.sax.saxutils import escape

from flask import Flask, render_template, jsonify, request, send_file
from werkzeug.utils import secure_filename

from firmware_analyzer import analyze_firmware
from secret_detector import detect_secrets
from component_detector import detect_components
from vulnerability_matcher import match_all_components


# ==================================================
# CONFIGURATION
# ==================================================

app = Flask(__name__)
def production_uploads_disabled():
    return (
        IS_PRODUCTION
        and os.environ.get(
            "FIRMVAULT_ENABLE_UPLOADS", "false"
        ).lower() != "true"
    )

# ==================================================
# ENVIRONMENT AND SECRET KEY CONFIGURATION
# ==================================================

FIRMVAULT_ENV = os.environ.get(
    "FIRMVAULT_ENV", "development"
).lower()

IS_PRODUCTION = FIRMVAULT_ENV == "production"

SECRET_KEY = os.environ.get("FIRMVAULT_SECRET_KEY")

if IS_PRODUCTION and not SECRET_KEY:
    raise RuntimeError(
        "FIRMVAULT_SECRET_KEY must be configured in production."
    )

app.secret_key = SECRET_KEY or "firmvault-local-demo-change-this-key"
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
UPLOAD_FOLDER = os.path.join(BASE_DIR, "uploads")
ANALYSIS_FOLDER = os.path.join(BASE_DIR, "analysis")

os.makedirs(UPLOAD_FOLDER, exist_ok=True)
os.makedirs(ANALYSIS_FOLDER, exist_ok=True)

app.config["MAX_CONTENT_LENGTH"] = 50 * 1024 * 1024

ALLOWED_EXTENSIONS = {"bin", "zip", "tar", "gz", "xz", "img"}


# ==================================================
# GENERAL HELPERS
# ==================================================

def allowed_file(filename):
    return (
        "." in filename
        and filename.rsplit(".", 1)[1].lower() in ALLOWED_EXTENSIONS
    )


def get_extension(filename):
    if "." not in filename:
        return ""
    return filename.rsplit(".", 1)[1].lower()


def safe_number(value, default=0):
    try:
        return int(value)
    except (TypeError, ValueError):
        return default


# ==================================================
# FIRMWARE NORMALIZATION
# ==================================================

def normalize_firmware(data, filename):
    if not isinstance(data, dict):
        data = {}

    files = data.get("files", [])
    if not isinstance(files, list):
        files = []

    signature_scan = data.get("signature_scan", {})
    if not isinstance(signature_scan, dict):
        signature_scan = {}

    signature_findings = data.get("signature_findings", [])
    if not isinstance(signature_findings, list):
        signature_findings = []

    signature_count = safe_number(
        data.get("signature_count", signature_scan.get("signatures_found", 0))
    )

    return {
        "filename": data.get("filename", filename),
        "original_size": safe_number(data.get("original_size")),
        "sha256": data.get("sha256", ""),
        "firmware_type": data.get(
            "firmware_type", get_extension(filename).upper()
        ),
        "extraction_status": data.get("extraction_status", "Unknown"),
        "extraction_message": data.get("extraction_message", ""),
        "extracted_size": safe_number(data.get("extracted_size")),
        "extracted_file_count": safe_number(
            data.get("extracted_file_count", len(files))
        ),
        "file_count": safe_number(data.get("file_count", len(files))),
        "files": files,
        "extracted_files": files,
        "signature_scan": signature_scan,
        "signature_findings": signature_findings,
        "signature_count": signature_count,
    }


# ==================================================
# SECRET NORMALIZATION
# ==================================================

def normalize_secrets(data):
    if not isinstance(data, dict):
        data = {}

    findings = data.get("findings", [])
    if not isinstance(findings, list):
        findings = []

    return {
        "scanned_files": safe_number(data.get("scanned_files")),
        "scanned_lines": safe_number(data.get("scanned_lines")),
        "findings_count": len(findings),
        "findings": findings,
    }


# ==================================================
# COMPONENT NORMALIZATION
# ==================================================

def normalize_components(data):
    if not isinstance(data, dict):
        data = {}

    components = data.get("components", [])
    if not isinstance(components, list):
        components = []

    return {
        "scanned_files": safe_number(data.get("scanned_files")),
        "scanned_lines": safe_number(data.get("scanned_lines")),
        "components_count": len(components),
        "findings_count": len(components),
        "components": components,
    }


# ==================================================
# VULNERABILITY NORMALIZATION
# ==================================================

def normalize_vulnerabilities(data):
    if not isinstance(data, dict):
        data = {}

    component_results = data.get("component_results", [])
    if not isinstance(component_results, list):
        component_results = []

    normalized_results = []
    all_cves = {}
    successful = 0
    failed = 0
    skipped = 0

    for result in component_results:
        if not isinstance(result, dict):
            continue

        cves = result.get("cves", [])
        if not isinstance(cves, list):
            cves = []

        unique_cves = {}
        for cve in cves:
            if isinstance(cve, dict) and cve.get("cve_id"):
                unique_cves[cve["cve_id"]] = cve

        component_cves = list(unique_cves.values())

        for cve in component_cves:
            cve_id = cve["cve_id"]
            if cve_id not in all_cves:
                all_cves[cve_id] = {
                    **cve,
                    "associated_components": [],
                }

            association = {
                "component": result.get("component"),
                "version": result.get("version"),
            }
            associations = all_cves[cve_id]["associated_components"]
            if association not in associations:
                associations.append(association)

        status = result.get("status", "Unknown")
        if status == "Completed":
            successful += 1
        elif status == "Error":
            failed += 1
        else:
            skipped += 1

        severity_counts = {
            "critical": 0,
            "high": 0,
            "medium": 0,
            "low": 0,
            "unknown": 0,
        }

        for cve in component_cves:
            severity = str(cve.get("severity", "UNKNOWN")).lower()
            if severity in severity_counts:
                severity_counts[severity] += 1
            else:
                severity_counts["unknown"] += 1

        normalized_results.append({
            **result,
            "status": status,
            "query_status": status,
            "total_results": safe_number(result.get("total_cves")),
            "returned_count": len(component_cves),
            "returned_cves": len(component_cves),
            "error": (
                result.get("message", "") if status == "Error" else ""
            ),
            "cves": component_cves,
            "vulnerability_summary": {
                "total": len(component_cves),
                **severity_counts,
            },
        })

    unique_cves = list(all_cves.values())

    return {
        "components_checked": safe_number(
            data.get("components_checked", len(normalized_results))
        ),
        "components_completed": successful,
        "components_with_errors": failed,
        "components_skipped": skipped,
        "total_cves": len(unique_cves),
        "cves": unique_cves,
        "component_results": normalized_results,
        "results": normalized_results,
        "checked_components": len(normalized_results),
        "assessment_note": data.get(
            "assessment_note",
            "CVE matches are preliminary and require manual verification.",
        ),
    }


# ==================================================
# PUBLIC HOME AND DASHBOARD (NO LOGIN REQUIRED)
# ==================================================

@app.route("/", methods=["GET"])
def index():
    return render_template("home.html")


@app.route("/dashboard", methods=["GET"])
def dashboard():
    return render_template("index.html")


# ==================================================
# HEALTH CHECK
# ==================================================

@app.route("/health", methods=["GET"])
def health():
    return jsonify({
        "status": "success",
        "message": "FirmVault backend is running.",
    })


# ==================================================
# UPLOAD FIRMWARE
# ==================================================

@app.route("/upload", methods=["POST"])
def upload_firmware():
    try:
        uploaded_file = None

        for field_name in request.files:
            candidate = request.files[field_name]
            if candidate and candidate.filename:
                uploaded_file = candidate
                break

        if uploaded_file is None:
            print("\n[FirmVault] No firmware file received.")
            print("Content type:", request.content_type)
            print("File fields:", list(request.files.keys()))
            print("Form fields:", list(request.form.keys()))
            return jsonify({
                "status": "error",
                "message": "No firmware file was received. Please select a file.",
            }), 400

        original_filename = secure_filename(uploaded_file.filename)
        if not original_filename:
            return jsonify({
                "status": "error",
                "message": "Invalid firmware filename.",
            }), 400

        if not allowed_file(original_filename):
            return jsonify({
                "status": "error",
                "message": "Unsupported firmware file format.",
            }), 400

        extension = get_extension(original_filename)
        stored_file = uuid.uuid4().hex + "." + extension
        filepath = os.path.join(UPLOAD_FOLDER, stored_file)
        uploaded_file.save(filepath)

        file_size = os.path.getsize(filepath)
        if file_size == 0:
            os.remove(filepath)
            return jsonify({
                "status": "error",
                "message": "The selected firmware file is empty.",
            }), 400

        print("\n[FirmVault] Upload successful")
        print("Filename:", original_filename)
        print("Stored file:", stored_file)
        print("Size:", file_size, "bytes")

        return jsonify({
            "status": "success",
            "message": "Firmware uploaded successfully.",
            "stored_file": stored_file,
            "filename": original_filename,
            "size_bytes": file_size,
        })

    except Exception:
        print("\n[FirmVault] UPLOAD ERROR")
        traceback.print_exc()
        return jsonify({
            "status": "error",
            "message": "Upload failed. Check the server terminal.",
        }), 500


# ==================================================
# ANALYZE FIRMWARE
# ==================================================

@app.route("/analyze/<stored_file>", methods=["GET"])
def analyze_uploaded_firmware(stored_file):

    stored_file = os.path.basename(stored_file)

    if (
        not stored_file
        or get_extension(stored_file) not in ALLOWED_EXTENSIONS
    ):
        return jsonify({
            "status": "error",
            "message": "Invalid firmware file identifier."
        }), 400

    filepath = os.path.join(UPLOAD_FOLDER, stored_file)

    if not os.path.isfile(filepath):
        return jsonify({
            "status": "error",
            "message": "Uploaded firmware file was not found.",
        }), 404

    analysis_id = os.path.splitext(stored_file)[0]
    output_folder = os.path.join(ANALYSIS_FOLDER, analysis_id)

    try:
        if os.path.exists(output_folder):
            shutil.rmtree(output_folder)
        os.makedirs(output_folder, exist_ok=True)

        print("\n" + "=" * 55)
        print("[FirmVault] ANALYSIS STARTED")
        print("File:", stored_file)
        print("=" * 55)

        # 1. Firmware analysis and raw signature scan.
        print("\n[1/4] Firmware analysis...")
        firmware_raw = analyze_firmware(filepath, output_folder)
        firmware_result = normalize_firmware(firmware_raw, stored_file)

        extraction_status = str(
            firmware_result["extraction_status"]
        ).strip().lower()

        extraction_succeeded = extraction_status in (
            "completed", "success", "successful"
        )

        # Signature-only mode is permitted only when the raw scanner
        # actually found signatures. It does not claim filesystem extraction.
        signature_only_mode = (
            not extraction_succeeded
            and get_extension(stored_file) in {"bin", "img"}
            and firmware_result["signature_count"] > 0
        )

        if signature_only_mode:
            firmware_result["analysis_mode"] = "Signature Scan Only"
            firmware_result["analysis_note"] = (
                "Raw firmware signature scanning completed. Filesystem "
                "extraction was unavailable, so secrets, software components, "
                "and NVD assessment were not performed."
            )
            print(
                "[FirmVault] Signature-only mode: filesystem extraction "
                "unavailable; continuing with raw signature evidence."
            )

        elif not extraction_succeeded:
            raise RuntimeError(
                "Firmware extraction failed: "
                + str(firmware_result["extraction_message"])
            )
        else:
            firmware_result["analysis_mode"] = "Full Static Analysis"
            firmware_result["analysis_note"] = (
                "Firmware extraction completed. Extracted content will be "
                "checked by the configured analysis modules."
            )

        # 2-4. Do not run extracted-file detectors on an empty output
        # directory in signature-only mode; that could imply checks occurred.
        if signature_only_mode:
            print("[2/4] Secret detection skipped (no extracted files).")
            secret_result = normalize_secrets({})

            print("[3/4] Component detection skipped (no extracted files).")
            component_result = normalize_components({})
            detected_components = []

            print("[4/4] NVD assessment skipped (no components detected).")
            vulnerability_raw = {
                "components_checked": 0,
                "components_completed": 0,
                "components_with_errors": 0,
                "components_skipped": 0,
                "total_cves": 0,
                "cves": [],
                "component_results": [],
                "assessment_note": (
                    "NVD lookup was not performed because no software "
                    "components were extracted and identified."
                ),
            }
            vulnerability_result = normalize_vulnerabilities(
                vulnerability_raw
            )

        else:
            print("[2/4] Secret detection...")
            secret_raw = detect_secrets(output_folder)
            secret_result = normalize_secrets(secret_raw)

            print("[3/4] Component detection...")
            component_raw = detect_components(output_folder)
            component_result = normalize_components(component_raw)
            detected_components = component_result["components"]

            firmware_result["component_count"] = len(detected_components)

            print("[4/4] NVD vulnerability assessment...")
            if detected_components:
                vulnerability_raw = match_all_components(
                    detected_components
                )
            else:
                vulnerability_raw = {
                    "components_checked": 0,
                    "components_completed": 0,
                    "components_with_errors": 0,
                    "components_skipped": 0,
                    "total_cves": 0,
                    "cves": [],
                    "component_results": [],
                    "assessment_note": (
                        "No software components were detected. "
                        "NVD lookup was not performed."
                    ),
                }

            vulnerability_result = normalize_vulnerabilities(
                vulnerability_raw
            )

            # Attach each component's corresponding NVD result.
            for component in detected_components:
                component_name = component.get("component")
                component_version = component.get("version")

                matching_result = next(
                    (
                        result
                        for result in vulnerability_result["component_results"]
                        if (
                            str(result.get("component", "")).lower()
                            == str(component_name).lower()
                            and str(result.get("version", "")).lower()
                            == str(component_version).lower()
                        )
                    ),
                    None,
                )

                if matching_result:
                    component["cves"] = matching_result["cves"]
                    component["vulnerability_summary"] = (
                        matching_result["vulnerability_summary"]
                    )
                    component["query_status"] = (
                        matching_result["query_status"]
                    )
                else:
                    component["cves"] = []
                    component["query_status"] = "Not checked"

        response_data = {
            "status": "success",
            "message": "Firmware analysis completed successfully.",
            "firmware_analysis": firmware_result,
            "secret_analysis": secret_result,
            "component_analysis": component_result,
            "vulnerability_analysis": vulnerability_result,
            # Compatibility with existing frontend keys.
            "firmware": firmware_result,
            "secrets": secret_result,
            "components": component_result,
            "vulnerabilities": vulnerability_result,
        }

        # Save the completed analysis so the PDF can be downloaded later.
        report_data_path = os.path.join(output_folder, "report_data.json")
        with open(report_data_path, "w", encoding="utf-8") as report_file:
            json.dump(response_data, report_file, indent=2, ensure_ascii=False, default=str)

        print("\n" + "=" * 55)
        print("[FirmVault] ANALYSIS COMPLETED")
        print("Analysis mode:", firmware_result.get("analysis_mode"))
        print("Signatures:", firmware_result["signature_count"])
        print("Detected components:", len(detected_components))
        print("Potential secrets:", secret_result["findings_count"])
        print("Unique CVEs:", vulnerability_result["total_cves"])
        print(
            "Successful NVD queries:",
            vulnerability_result["components_completed"],
        )
        print(
            "Failed NVD queries:",
            vulnerability_result["components_with_errors"],
        )
        print("=" * 55 + "\n")

        return jsonify(response_data)

    except Exception as exc:
        print("\n" + "=" * 55)
        print("[FirmVault] ANALYSIS FAILED")
        print("File:", stored_file)
        print("Error:", str(exc))
        traceback.print_exc()
        print("=" * 55 + "\n")

        return jsonify({
            "status": "error",
            "message": (
                "Firmware analysis failed. "
                "Check the server terminal for details."
            ),
        }), 500



# ==================================================
# PDF SECURITY REPORT
# ==================================================


@app.route("/report/<stored_file>", methods=["GET"])
def download_report(stored_file):
    """Generate a structured PDF report from the saved firmware analysis."""
    try:
        stored_file = os.path.basename(stored_file)

        if (
            not stored_file
            or get_extension(stored_file) not in ALLOWED_EXTENSIONS
        ):
            return jsonify({
                "status": "error",
                "message": "Invalid report identifier."
            }), 400

        analysis_id = os.path.splitext(stored_file)[0]
        report_data_path = os.path.join(
            ANALYSIS_FOLDER, analysis_id, "report_data.json"
        )

        if not os.path.isfile(report_data_path):
            return jsonify({
                "status": "error",
                "message": "No saved analysis report found. Analyze this firmware first."
            }), 404

        with open(report_data_path, "r", encoding="utf-8") as report_file:
            data = json.load(report_file)

        try:
            from reportlab.lib import colors
            from reportlab.lib.enums import TA_CENTER
            from reportlab.lib.pagesizes import A4
            from reportlab.lib.styles import (
                getSampleStyleSheet,
                ParagraphStyle
            )
            from reportlab.lib.units import mm
            from reportlab.platypus import (
                SimpleDocTemplate,
                Paragraph,
                Spacer,
                Table,
                LongTable,
                TableStyle,
                PageBreak
            )
        except ImportError:
            return jsonify({
                "status": "error",
                "message": "PDF library is missing. Run: pip install reportlab"
            }), 500

        # --------------------------------------------------
        # REPORT DATA
        # --------------------------------------------------

        fw = data.get("firmware_analysis", data.get("firmware", {})) or {}
        secrets = data.get("secret_analysis", data.get("secrets", {})) or {}
        components = data.get("component_analysis", data.get("components", {})) or {}
        vulns = data.get(
            "vulnerability_analysis",
            data.get("vulnerabilities", {})
        ) or {}

        secret_findings = secrets.get("findings", []) or []
        detected_components = components.get("components", []) or []
        cves = vulns.get("cves", []) or []

        # --------------------------------------------------
        # PDF DOCUMENT
        # --------------------------------------------------

        buffer = BytesIO()

        PAGE_WIDTH, PAGE_HEIGHT = A4
        LEFT_MARGIN = 16 * mm
        RIGHT_MARGIN = 16 * mm
        CONTENT_WIDTH = PAGE_WIDTH - LEFT_MARGIN - RIGHT_MARGIN

        doc = SimpleDocTemplate(
            buffer,
            pagesize=A4,
            rightMargin=RIGHT_MARGIN,
            leftMargin=LEFT_MARGIN,
            topMargin=18 * mm,
            bottomMargin=19 * mm,
            title="FirmVault IoT Firmware Security Report",
            author="FirmVault",
            subject="Static IoT Firmware Security Assessment"
        )

        styles = getSampleStyleSheet()

        styles.add(ParagraphStyle(
            name="FVTitle",
            parent=styles["Title"],
            fontName="Helvetica-Bold",
            fontSize=24,
            leading=29,
            alignment=TA_CENTER,
            textColor=colors.HexColor("#292044"),
            spaceAfter=3 * mm
        ))

        styles.add(ParagraphStyle(
            name="FVSubtitle",
            parent=styles["Heading2"],
            fontName="Helvetica",
            fontSize=12,
            leading=16,
            alignment=TA_CENTER,
            textColor=colors.HexColor("#625879"),
            spaceAfter=5 * mm
        ))

        styles.add(ParagraphStyle(
            name="FVSection",
            parent=styles["Heading2"],
            fontName="Helvetica-Bold",
            fontSize=13,
            leading=16,
            textColor=colors.HexColor("#292044"),
            spaceBefore=5 * mm,
            spaceAfter=2.5 * mm,
            keepWithNext=True
        ))

        styles.add(ParagraphStyle(
            name="FVSubsection",
            parent=styles["Heading3"],
            fontName="Helvetica-Bold",
            fontSize=10,
            leading=13,
            textColor=colors.HexColor("#40345D"),
            spaceBefore=3 * mm,
            spaceAfter=2 * mm,
            keepWithNext=True
        ))

        styles.add(ParagraphStyle(
            name="FVBody",
            parent=styles["BodyText"],
            fontName="Helvetica",
            fontSize=8.5,
            leading=12,
            spaceAfter=2 * mm,
            wordWrap="CJK"
        ))

        styles.add(ParagraphStyle(
            name="FVSmall",
            parent=styles["BodyText"],
            fontName="Helvetica",
            fontSize=7,
            leading=9,
            wordWrap="CJK"
        ))

        styles.add(ParagraphStyle(
            name="FVCell",
            parent=styles["BodyText"],
            fontName="Helvetica",
            fontSize=7,
            leading=9,
            wordWrap="CJK"
        ))

        styles.add(ParagraphStyle(
            name="FVHeader",
            parent=styles["BodyText"],
            fontName="Helvetica-Bold",
            fontSize=7,
            leading=9,
            textColor=colors.white,
            wordWrap="CJK"
        ))

        styles.add(ParagraphStyle(
            name="FVNote",
            parent=styles["BodyText"],
            fontName="Helvetica",
            fontSize=8,
            leading=11,
            textColor=colors.HexColor("#443B55"),
            backColor=colors.HexColor("#F2EFF8"),
            borderColor=colors.HexColor("#D7D0E5"),
            borderWidth=0.5,
            borderPadding=7,
            spaceBefore=2 * mm,
            spaceAfter=3 * mm
        ))

        story = []

        # --------------------------------------------------
        # HELPERS
        # --------------------------------------------------

        def safe_text(value, fallback="Not available"):
            if value is None or value == "":
                value = fallback

            return escape(str(value))

        def cell(value, style=None):
            return Paragraph(
                safe_text(value),
                style or styles["FVCell"]
            )

        def make_table(rows, widths=None):
            if not rows:
                return

            header = [
                Paragraph(safe_text(value), styles["FVHeader"])
                for value in rows[0]
            ]

            table_data = [header]

            for row in rows[1:]:
                table_data.append([
                    cell(value) for value in row
                ])

            table = LongTable(
                table_data,
                colWidths=widths,
                repeatRows=1,
                hAlign="LEFT",
                splitByRow=1
            )

            table.setStyle(TableStyle([
                ("BACKGROUND", (0, 0), (-1, 0),
                 colors.HexColor("#292044")),

                ("GRID", (0, 0), (-1, -1),
                 0.35, colors.HexColor("#D7D2E2")),

                ("VALIGN", (0, 0), (-1, -1), "TOP"),

                ("LEFTPADDING", (0, 0), (-1, -1), 5),
                ("RIGHTPADDING", (0, 0), (-1, -1), 5),
                ("TOPPADDING", (0, 0), (-1, -1), 5),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 5),

                ("ROWBACKGROUNDS", (0, 1), (-1, -1), [
                    colors.white,
                    colors.HexColor("#F7F5FA")
                ])
            ]))

            story.append(table)
            story.append(Spacer(1, 3 * mm))

        def section(title):
            story.append(Paragraph(title, styles["FVSection"]))

        def page_footer(canvas, document):
            canvas.saveState()

            canvas.setStrokeColor(colors.HexColor("#D7D2E2"))
            canvas.setLineWidth(0.5)
            canvas.line(
                LEFT_MARGIN,
                13 * mm,
                PAGE_WIDTH - RIGHT_MARGIN,
                13 * mm
            )

            canvas.setFont("Helvetica", 7)
            canvas.setFillColor(colors.HexColor("#716982"))

            canvas.drawString(
                LEFT_MARGIN,
                8 * mm,
                "FirmVault | IoT Firmware Security Analysis"
            )

            canvas.drawRightString(
                PAGE_WIDTH - RIGHT_MARGIN,
                8 * mm,
                "Page " + str(document.page)
            )

            canvas.restoreState()

        def component_name(item):
            return item.get(
                "component",
                item.get("name", "Unknown")
            )

        # --------------------------------------------------
        # TITLE
        # --------------------------------------------------

        story.append(Paragraph("FirmVault", styles["FVTitle"]))

        story.append(Paragraph(
            "IoT Firmware Security Analysis Report",
            styles["FVSubtitle"]
        ))

        story.append(Paragraph(
            "Generated: " + safe_text(
                datetime.now().astimezone().strftime(
                    "%Y-%m-%d %H:%M:%S %Z"
                )
            ),
            styles["FVSmall"]
        ))

        story.append(Spacer(1, 4 * mm))

        # --------------------------------------------------
        # 1. FIRMWARE OVERVIEW
        # --------------------------------------------------

        section("1. Firmware Overview")

        overview_rows = [
            ["Field", "Value"],
            ["Original filename", fw.get("filename", stored_file)],
            ["Firmware type", fw.get(
                "firmware_type",
                get_extension(stored_file).upper()
            )],
            ["Original size (bytes)", fw.get("original_size", 0)],
            ["SHA-256", fw.get("sha256", "Not available")],
            ["Extraction status", fw.get("extraction_status", "Unknown")],
            ["Extracted files", fw.get("extracted_file_count", 0)],
            ["Analysis mode", fw.get("analysis_mode", "Not available")],
            ["Detected components", len(detected_components)]
        ]

        make_table(
            overview_rows,
            [48 * mm, CONTENT_WIDTH - 48 * mm]
        )

        # --------------------------------------------------
        # 2. FIRMWARE SIGNATURE SCAN
        # --------------------------------------------------

        section("2. Firmware Signature Scan")

        signature_findings = fw.get("signature_findings", []) or []

        sig_rows = [[
            "Signature",
            "Offset",
            "Detection type",
            "Confidence"
        ]]

        for item in signature_findings:
            if not isinstance(item, dict):
                continue

            sig_rows.append([
                item.get(
                    "name",
                    item.get(
                        "signature",
                        item.get("description", "Unknown")
                    )
                ),
                item.get("offset", "Unknown"),
                item.get(
                    "detection_type",
                    item.get("type", "Unknown")
                ),
                item.get("confidence", "Unknown")
            ])

        if len(sig_rows) == 1:
            sig_rows.append([
                "No signature findings", "-", "-", "-"
            ])

        make_table(
            sig_rows,
            [58 * mm, 35 * mm, 45 * mm, 40 * mm]
        )

        story.append(Paragraph(
            "Signature matches identify possible firmware structures or "
            "embedded file-system markers. Multiple matches do not necessarily "
            "represent separate complete file systems.",
            styles["FVSmall"]
        ))

        # --------------------------------------------------
        # 3. SECRET DETECTION
        # --------------------------------------------------

        section("3. Secret Detection")

        story.append(Paragraph(
            "Files scanned: " +
            str(secrets.get("scanned_files", 0)) +
            " | Lines scanned: " +
            str(secrets.get("scanned_lines", 0)) +
            " | Potential findings: " +
            str(secrets.get(
                "findings_count",
                len(secret_findings)
            )),
            styles["FVBody"]
        ))

        story.append(Paragraph(
            "The following table lists finding locations only. Sensitive "
            "values are intentionally excluded from this report.",
            styles["FVSmall"]
        ))

        sec_rows = [[
            "Finding type",
            "File path",
            "Line",
            "Status"
        ]]

        for item in secret_findings:
            if not isinstance(item, dict):
                continue

            sec_rows.append([
                item.get(
                    "type",
                    item.get("name", "Potential secret")
                ),
                item.get(
                    "file",
                    item.get("file_path", "Unknown")
                ),
                item.get("line", "Unknown"),
                item.get("severity", "Review Required")
            ])

        if len(sec_rows) == 1:
            sec_rows.append([
                "No potential secrets detected", "-", "-", "-"
            ])

        make_table(
            sec_rows,
            [38 * mm, 76 * mm, 18 * mm, 46 * mm]
        )

        story.append(Paragraph(
            "Secret-pattern matches are potential findings, not proof of "
            "active credentials. Review the referenced file and surrounding "
            "context before classifying a finding as an exposed secret.",
            styles["FVNote"]
        ))

        # --------------------------------------------------
        # 4. COMPONENT DETECTION
        # --------------------------------------------------

        section("4. Software Component Detection")

        story.append(Paragraph(
            "Components detected: " + str(len(detected_components)),
            styles["FVBody"]
        ))

        comp_rows = [[
            "Component",
            "Detected version",
            "Detection evidence"
        ]]

        for item in detected_components:
            if not isinstance(item, dict):
                continue

            comp_rows.append([
                component_name(item),
                item.get("version", "Unknown"),
                item.get(
                    "evidence",
                    item.get("source", "Not specified")
                )
            ])

        if len(comp_rows) == 1:
            comp_rows.append([
                "No software components detected", "-", "-"
            ])

        make_table(
            comp_rows,
            [40 * mm, 65 * mm, CONTENT_WIDTH - 105 * mm]
        )

        # --------------------------------------------------
        # 5. NVD QUERY SUMMARY
        # --------------------------------------------------

        section("5. NVD Vulnerability Assessment")

        story.append(Paragraph(
            "Components checked: " +
            str(vulns.get("components_checked", 0)) +
            " | Successful queries: " +
            str(vulns.get("components_completed", 0)) +
            " | Failed queries: " +
            str(vulns.get("components_with_errors", 0)) +
            " | Unique CVE records: " +
            str(vulns.get("total_cves", len(cves))),
            styles["FVBody"]
        ))

        story.append(Paragraph(
            "NVD results may include CPE-associated records and keyword-search "
            "candidates. A returned CVE record is not, by itself, confirmation "
            "that the firmware is affected.",
            styles["FVNote"]
        ))

        # --------------------------------------------------
        # CVE RECORD TABLE
        # --------------------------------------------------

        cve_rows = [[
            "CVE ID",
            "Severity",
            "CVSS",
            "Component",
            "Description"
        ]]

        for item in cves[:100]:
            if not isinstance(item, dict):
                continue

            associations = item.get("associated_components", []) or []

            associated_names = []
            for association in associations:
                if isinstance(association, dict):
                    name = association.get("component", "Unknown")
                    version = association.get("version", "")
                    label = str(name)

                    if version:
                        label += " " + str(version)

                    associated_names.append(label)

            if not associated_names:
                associated_names = [
                    item.get("component", "Not specified")
                ]

            cve_rows.append([
                item.get("cve_id", "Unknown"),
                item.get("severity", "Unknown"),
                item.get(
                    "cvss",
                    item.get("cvss_score", "Unknown")
                ),
                ", ".join(associated_names),
                item.get(
                    "description",
                    "Description not provided"
                )
            ])

        if len(cve_rows) == 1:
            cve_rows.append([
                "No CVE records returned", "-", "-", "-", "-"
            ])

        make_table(
            cve_rows,
            [25 * mm, 19 * mm, 14 * mm, 43 * mm, CONTENT_WIDTH - 101 * mm]
        )

        if len(cves) > 100:
            story.append(Paragraph(
                "Only the first 100 unique CVE records are included in this "
                "PDF. Additional records may be available in the dashboard.",
                styles["FVSmall"]
            ))

        # --------------------------------------------------
        # 6. APPLICABILITY AND CONFIDENCE
        # --------------------------------------------------

        section("6. CVE Applicability and Evidence Review")

        story.append(Paragraph(
            "Applicability describes how strongly the available component "
            "and version evidence supports a possible relationship with "
            "the CVE. It does not establish exploitability.",
            styles["FVBody"]
        ))

        applicability_rows = [[
            "CVE ID",
            "Applicability",
            "Confidence",
            "Evidence / explanation"
        ]]

        for item in cves[:100]:
            if not isinstance(item, dict):
                continue

            applicability = item.get(
                "applicability_status",
                "Applicability Inconclusive"
            )

            confidence = item.get(
                "confidence",
                "Needs verification"
            )

            explanation = item.get(
                "applicability_reason",
                item.get(
                    "applicability_explanation",
                    "Manual verification is required."
                )
            )

            applicability_rows.append([
                item.get("cve_id", "Unknown"),
                applicability,
                confidence,
                explanation
            ])

        if len(applicability_rows) == 1:
            applicability_rows.append([
                "No CVE records",
                "-",
                "-",
                "No applicability data available."
            ])

        make_table(
            applicability_rows,
            [27 * mm, 42 * mm, 31 * mm, CONTENT_WIDTH - 100 * mm]
        )

        # --------------------------------------------------
        # 7. COMPONENT QUERY STATUS
        # --------------------------------------------------

        section("7. Component Lookup Status")

        component_results = vulns.get(
            "component_results",
            vulns.get("results", [])
        ) or []

        query_rows = [[
            "Component",
            "Version",
            "Query status",
            "Returned CVEs"
        ]]

        for item in component_results:
            if not isinstance(item, dict):
                continue

            query_rows.append([
                item.get("component", "Unknown"),
                item.get("version", "Unknown"),
                item.get("status", "Unknown"),
                item.get(
                    "returned_count",
                    item.get("returned_cves", 0)
                )
            ])

        if len(query_rows) == 1:
            query_rows.append([
                "No component queries", "-", "-", "0"
            ])

        make_table(
            query_rows,
            [43 * mm, 62 * mm, 43 * mm, CONTENT_WIDTH - 148 * mm]
        )

        # --------------------------------------------------
        # 8. ASSESSMENT NOTES
        # --------------------------------------------------

        section("8. Assessment Notes")

        analysis_note = fw.get("analysis_note", "")
        assessment_note = vulns.get("assessment_note", "")

        if analysis_note:
            story.append(Paragraph(
                safe_text(analysis_note),
                styles["FVBody"]
            ))

        if assessment_note:
            story.append(Paragraph(
                safe_text(assessment_note),
                styles["FVBody"]
            ))

        story.append(Paragraph(
            "<b>Important interpretation guidance</b>",
            styles["FVBody"]
        ))

        interpretation_points = [
            "A version-range match indicates that the detected version "
            "appears to fall within a vulnerability's stated version "
            "boundaries. It does not confirm that vulnerable code is present "
            "or enabled.",

            "A keyword-search candidate is a possible association returned "
            "by a text-based search. It requires additional component identity "
            "and version verification.",

            "An inconclusive applicability result means that the available "
            "evidence is insufficient to determine whether the firmware is "
            "affected.",

            "A failed or skipped NVD query is unknown, not evidence that "
            "the component is secure.",

            "Secret-pattern matches and firmware signature matches also "
            "require manual examination before final conclusions."
        ]

        for point in interpretation_points:
            story.append(Paragraph(
                "• " + safe_text(point),
                styles["FVBody"]
            ))

        story.append(Spacer(1, 4 * mm))

        story.append(Paragraph(
            "<b>Overall limitation:</b> FirmVault performs automated static "
            "analysis and preliminary vulnerability correlation. Results "
            "support security triage and further investigation; they do not "
            "replace manual firmware validation or a professional security audit.",
            styles["FVNote"]
        ))

        # --------------------------------------------------
        # BUILD AND DOWNLOAD
        # --------------------------------------------------

        doc.build(
            story,
            onFirstPage=page_footer,
            onLaterPages=page_footer
        )

        buffer.seek(0)

        safe_name = (
            os.path.splitext(stored_file)[0]
            + "_FirmVault_Report.pdf"
        )

        return send_file(
            buffer,
            mimetype="application/pdf",
            as_attachment=True,
            download_name=safe_name
        )

    except Exception as exc:
        print("\n[FirmVault] PDF REPORT ERROR")
        traceback.print_exc()

        return jsonify({
            "status": "error",
            "message": "PDF report generation failed: " + str(exc)
        }), 500


# ==================================================
# ERROR HANDLERS
# ==================================================

@app.errorhandler(413)
def file_too_large(error):
    return jsonify({
        "status": "error",
        "message": "File exceeds the 50 MB upload limit.",
    }), 413


# ==================================================
# START APPLICATION
# ==================================================

if __name__ == "__main__":
    app.run(
        host="127.0.0.1",
        port=int(os.environ.get("PORT", 5000)),
        debug=not IS_PRODUCTION,
    )