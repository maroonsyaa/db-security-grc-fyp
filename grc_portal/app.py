import secrets
import json

from flask import Flask, render_template, request, session
from jsonschema.exceptions import ValidationError

from services.validation_service import validate_findings
from services.scanner_service import run_scan, ScannerError

from services.assessment_service import (
    save_assessment,
    get_assessment
)

app = Flask(__name__)
# Temporary session key for the local development prototype
app.secret_key = secrets.token_hex(32)

# Limit uploaded requests to 1 MB for the current prototype
app.config["MAX_CONTENT_LENGTH"] = 1024 * 1024

@app.context_processor
def inject_csrf_token():
    if "csrf_token" not in session:
        session["csrf_token"] = secrets.token_hex(32)

    return {"csrf_token": session["csrf_token"]}

def remember_assessment(data):
    """Associate the current assessment with the browser session."""

    assessment_id = save_assessment(
        data,
        session.get("assessment_id")
    )

    session["assessment_id"] = assessment_id


def current_assessment():
    """Retrieve the assessment associated with this session."""

    return get_assessment(
        session.get("assessment_id")
    )


def process_assessment(data):
    """Validate findings and prepare assessment summary."""

    validate_findings(data)

    run = data["run"]
    findings = data["findings"]

    summary = {
        "target_name": run["target_name"],
        "platform": run["platform"],
        "profile": run["selected_profile"],
        "run_status": run["status"],
        "total": len(findings),

        "passed": sum(
            item["status"] == "PASS"
            for item in findings
        ),

        "failed": sum(
            item["status"] == "FAIL"
            for item in findings
        ),

        "unknown": sum(
            item["status"] == "UNKNOWN"
            for item in findings
        ),

        "not_applicable": sum(
            item["status"] == "N/A"
            for item in findings
        )
    }

    return summary, findings


@app.route("/")
def home():
    return render_template("assessment.html")

@app.route("/dashboard")
def dashboard():

    data = current_assessment()

    if data is None:
        return render_template("dashboard.html")

    summary, findings = process_assessment(data)

    total = summary["total"]

    # Finding status distribution
    status_items = [
        ("Passed", summary["passed"], "pass"),
        ("Failed", summary["failed"], "fail"),
        ("Unknown", summary["unknown"], "unknown"),
        ("Not Applicable", summary["not_applicable"], "na")
    ]

    status_distribution = []
    status_ends = []
    cumulative = 0

    for label, count, css_class in status_items:

        percentage = (count / total * 100) if total else 0

        status_distribution.append({
            "label": label,
            "count": count,
            "percentage": round(percentage, 1),
            "css_class": css_class
        })

        cumulative += count

        status_ends.append(
            (cumulative / total * 100) if total else 0
        )

    # Failed findings grouped by proposed severity
    severity_distribution = []

    for severity in ("HIGH", "MEDIUM", "LOW"):

        count = sum(
            item["status"] == "FAIL"
            and item["severity"] == severity
            for item in findings
        )

        percentage = (
            count / summary["failed"] * 100
            if summary["failed"] else 0
        )

        severity_distribution.append({
            "label": severity.title(),
            "count": count,
            "percentage": percentage,
            "css_class": severity.lower()
        })

        # Findings requiring further review
    attention_findings = [
        item for item in findings
        if item["status"] in ("FAIL", "UNKNOWN")
    ]

    severity_order = {
        "HIGH": 0,
        "MEDIUM": 1,
        "LOW": 2
    }

    # Show confirmed failures before unknown findings
    attention_findings.sort(
        key=lambda item: (
            0 if item["status"] == "FAIL" else 1,
            severity_order.get(item["severity"], 3)
        )
    )

    return render_template(
        "dashboard.html",
        summary=summary,
        findings=findings,
        status_distribution=status_distribution,
        status_ends=status_ends,
        severity_distribution=severity_distribution,
        attention_findings=attention_findings
    )

@app.route("/import-assessment", methods=["POST"])
def import_assessment():

    uploaded_file = request.files.get("findings_file")

    # Check whether a file has been selected
    if not uploaded_file or uploaded_file.filename == "":
        return render_template(
            "assessment.html",
            error="Please select a JSON file."
        ), 400

    # Check file extension
    if not uploaded_file.filename.lower().endswith(".json"):
        return render_template(
            "assessment.html",
            error="Only JSON files are accepted."
        ), 400

    try:

        # Read uploaded JSON file
        data = json.load(uploaded_file)

        # Validate and process assessment
        summary, findings = process_assessment(data)

        remember_assessment(data)

        return render_template(
            "assessment.html",
            success="Assessment imported successfully.",
            summary=summary,
            findings=findings
        )

    except (json.JSONDecodeError, UnicodeDecodeError):

        return render_template(
            "assessment.html",
            error="The selected file contains invalid JSON."
        ), 400

    except ValidationError:

        return render_template(
            "assessment.html",
            error="The file does not match findings schema v1.1.0."
        ), 400

@app.route("/start-scan", methods=["POST"])
def start_scan():

    # Verify scan request security token
    expected_token = session.get("csrf_token")
    submitted_token = request.form.get("csrf_token", "")

    if not expected_token or not secrets.compare_digest(
        expected_token.encode("utf-8"),
        submitted_token.encode("utf-8")
    ):
        return render_template(
            "assessment.html",
            error="Invalid scan request. Please refresh the page."
        ), 400

    # Receive scan configuration
    platform = request.form.get("platform", "")
    level = request.form.get("level", "")
    target_name = request.form.get("target_name", "").strip()

    # Verify authorisation confirmation
    if request.form.get("authorized") != "yes":
        return render_template(
            "assessment.html",
            error="Please confirm that you are authorised "
                  "to assess this database."
        ), 400

    # Validate assessment level
    if level not in ("1", "2"):
        return render_template(
            "assessment.html",
            error="Invalid assessment level."
        ), 400

    try:

        # Execute Module A
        data = run_scan(
            platform,
            int(level),
            target_name
        )

        # Reuse existing assessment processing
        summary, findings = process_assessment(data)

        remember_assessment(data)

        # Handle incomplete assessment
        if summary["run_status"] == "INCOMPLETE":
            return render_template(
                "assessment.html",
                error="The assessment is incomplete. "
                      "Review the available findings.",
                summary=summary,
                findings=findings
            )

        # Display completed assessment
        return render_template(
            "assessment.html",
            success="Live assessment completed successfully.",
            summary=summary,
            findings=findings
        )

    except ScannerError as exc:
        return render_template(
            "assessment.html",
            error=str(exc)
        ), 400

    except ValidationError:
        return render_template(
            "assessment.html",
            error="Generated findings do not match "
                  "schema v1.1.0."
        ), 500

if __name__ == "__main__":
    app.run(debug=True)