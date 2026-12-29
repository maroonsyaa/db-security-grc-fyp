import secrets
import json

from flask import Flask, render_template, request, session
from jsonschema.exceptions import ValidationError

from services.validation_service import validate_findings
from services.scanner_service import run_scan, ScannerError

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