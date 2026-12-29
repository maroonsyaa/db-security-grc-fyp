import json

from flask import Flask, render_template, request
from jsonschema.exceptions import ValidationError

from services.validation_service import validate_findings


app = Flask(__name__)

# Limit uploaded requests to 1 MB for the current prototype
app.config["MAX_CONTENT_LENGTH"] = 1024 * 1024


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

        # Validate against Module A schema
        validate_findings(data)

        # Extract assessment information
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


if __name__ == "__main__":
    app.run(debug=True)