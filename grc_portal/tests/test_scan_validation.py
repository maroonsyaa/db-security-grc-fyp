import json
import sys

from pathlib import Path

import pytest


PORTAL_DIR = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PORTAL_DIR))

from app import app
from services import scanner_service


@pytest.fixture
def client(monkeypatch):

    app.config["TESTING"] = True

    # Invalid requests must never launch the scanner.
    def blocked_scanner(*args, **kwargs):
        pytest.fail("Invalid request attempted to execute scanner.")

    monkeypatch.setattr(
        scanner_service.subprocess,
        "run",
        blocked_scanner
    )

    with app.test_client() as client:

        with client.session_transaction() as session:
            session["csrf_token"] = "test-token"

        yield client


@pytest.mark.parametrize(
    "changes, expected_message",
    [
        (
            {"target_name": ""},
            "Invalid target name."
        ),
        (
            {"target_name": "PG Bat Lab"},
            "Invalid target name."
        ),
        (
            {"authorized": ""},
            "Please confirm that you are authorised"
        ),
        (
            {"platform": "oracle"},
            "Unsupported database platform."
        ),
        (
            {"platform": "postgresql", "level": "2"},
            "PostgreSQL currently supports Level 1 only."
        ),
        (
            {"level": "3"},
            "Invalid assessment level."
        ),
        (
            {"csrf_token": ""},
            "Invalid scan request."
        ),
        (
            {"csrf_token": "incorrect-token"},
            "Invalid scan request."
        )
    ]
)
def test_invalid_scan_requests(
    client,
    changes,
    expected_message
):

    form_data = {
        "target_name": "PG-Bat-Test",
        "platform": "postgresql",
        "level": "1",
        "authorized": "yes",
        "csrf_token": "test-token"
    }

    form_data.update(changes)

    response = client.post(
        "/start-scan",
        data=form_data
    )

    assert response.status_code == 400
    assert expected_message in response.get_data(as_text=True)

def valid_scan_form():
    return {
        "target_name": "PG-Bat-Test",
        "platform": "postgresql",
        "level": "1",
        "authorized": "yes",
        "csrf_token": "test-token"
    }


def test_scanner_timeout(client, monkeypatch):

    def simulate_timeout(*args, **kwargs):
        raise scanner_service.subprocess.TimeoutExpired(
            cmd="scanner",
            timeout=90
        )

    monkeypatch.setattr(
        scanner_service.subprocess,
        "run",
        simulate_timeout
    )

    response = client.post(
        "/start-scan",
        data=valid_scan_form()
    )

    assert response.status_code == 400

    assert (
        "The assessment exceeded the time limit."
        in response.get_data(as_text=True)
    )


def test_scanner_execution_failure(client, monkeypatch):

    def simulate_failure(*args, **kwargs):
        raise OSError("Simulated execution failure")

    monkeypatch.setattr(
        scanner_service.subprocess,
        "run",
        simulate_failure
    )

    response = client.post(
        "/start-scan",
        data=valid_scan_form()
    )

    assert response.status_code == 400

    assert (
        "Unable to execute the assessment scanner."
        in response.get_data(as_text=True)
    )

def test_incomplete_assessment(client, monkeypatch):

    project_root = PORTAL_DIR.parent

    sample_path = (
        project_root / "shared_data" / "sample_findings.json"
    )

    with sample_path.open("r", encoding="utf-8") as file:
        data = json.load(file)

    # Simulate an incomplete assessment using sample findings
    data["run"]["status"] = "INCOMPLETE"

    def simulate_incomplete_scan(*args, **kwargs):
        return data

    monkeypatch.setattr(
        "app.run_scan",
        simulate_incomplete_scan
    )

    form_data = valid_scan_form()

    form_data.update({
        "target_name": data["run"]["target_name"],
        "platform": data["run"]["platform"],
        "level": data["run"]["profile"][1:]
    })

    response = client.post(
        "/start-scan",
        data=form_data
    )

    assert response.status_code == 200

    page = response.get_data(as_text=True)

    assert "The assessment is incomplete." in page
    assert "INCOMPLETE" in page
    assert "Live assessment completed successfully." not in page


def test_invalid_generated_findings(client, monkeypatch):

    def simulate_invalid_findings(*args, **kwargs):
        return {"invalid": "findings"}

    monkeypatch.setattr(
        "app.run_scan",
        simulate_invalid_findings
    )

    response = client.post(
        "/start-scan",
        data=valid_scan_form()
    )

    assert response.status_code == 500

    assert (
        "Generated findings do not match"
        in response.get_data(as_text=True)
    )