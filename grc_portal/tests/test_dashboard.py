import io
import json
import sys

from collections import Counter
from contextlib import contextmanager
from pathlib import Path

import pytest

from flask import template_rendered


PORTAL_DIR = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PORTAL_DIR))

from app import app


@pytest.fixture
def client():

    app.config["TESTING"] = True

    return app.test_client()


@pytest.fixture
def sample_data():

    sample_path = (
        PORTAL_DIR.parent
        / "shared_data"
        / "sample_findings.json"
    )

    with sample_path.open("r", encoding="utf-8-sig") as file:
        return json.load(file)


def import_sample(client, data):

    response = client.post(
        "/import-assessment",
        data={
            "findings_file": (
                io.BytesIO(
                    json.dumps(data).encode("utf-8")
                ),
                "test_findings.json"
            )
        },
        content_type="multipart/form-data"
    )

    assert response.status_code == 200

    assert (
        "Assessment imported successfully."
        in response.get_data(as_text=True)
    )


@contextmanager
def capture_dashboard_context():

    rendered = []

    def record(sender, template, context, **extra):
        rendered.append(context)

    template_rendered.connect(record, app)

    try:
        yield rendered
    finally:
        template_rendered.disconnect(record, app)


def test_empty_dashboard(client):

    response = client.get("/dashboard")

    assert response.status_code == 200

    assert (
        "No Active Assessment"
        in response.get_data(as_text=True)
    )


def test_dashboard_after_import(client, sample_data):

    import_sample(client, sample_data)

    response = client.get("/dashboard")

    assert response.status_code == 200

    assert (
        sample_data["run"]["target_name"]
        in response.get_data(as_text=True)
    )


def test_dashboard_statistics(client, sample_data):

    import_sample(client, sample_data)

    with capture_dashboard_context() as rendered:
        response = client.get("/dashboard")

    assert response.status_code == 200

    summary = rendered[-1]["summary"]

    counts = Counter(
        item["status"]
        for item in sample_data["findings"]
    )

    assert summary["total"] == len(
        sample_data["findings"]
    )

    assert summary["passed"] == counts["PASS"]
    assert summary["failed"] == counts["FAIL"]
    assert summary["unknown"] == counts["UNKNOWN"]
    assert summary["not_applicable"] == counts["N/A"]


def test_dashboard_charts(client, sample_data):

    import_sample(client, sample_data)

    with capture_dashboard_context() as rendered:
        response = client.get("/dashboard")

    assert response.status_code == 200

    context = rendered[-1]

    counts = Counter(
        item["status"]
        for item in sample_data["findings"]
    )

    total = len(sample_data["findings"])

    for item, status in zip(
        context["status_distribution"],
        ("PASS", "FAIL", "UNKNOWN", "N/A")
    ):

        expected_percentage = (
            round(counts[status] / total * 100, 1)
            if total else 0
        )

        assert item["count"] == counts[status]

        assert (
            item["percentage"] == expected_percentage
        )

    failed_severity = Counter(
        item["severity"]
        for item in sample_data["findings"]
        if item["status"] == "FAIL"
    )

    for item in context["severity_distribution"]:

        assert item["count"] == failed_severity[
            item["label"].upper()
        ]


def test_attention_findings(client, sample_data):

    import_sample(client, sample_data)

    with capture_dashboard_context() as rendered:
        response = client.get("/dashboard")

    assert response.status_code == 200

    attention = rendered[-1]["attention_findings"]

    expected = [
        item for item in sample_data["findings"]
        if item["status"] in ("FAIL", "UNKNOWN")
    ]

    assert len(attention) == len(expected)

    assert {
        item["rule_id"] for item in attention
    } == {
        item["rule_id"] for item in expected
    }

    assert all(
        item["status"] in ("FAIL", "UNKNOWN")
        for item in attention
    )


def test_assessment_replacement(client, sample_data):

    import_sample(client, sample_data)

    sample_data["run"]["target_name"] = (
        "Dashboard-Replacement-Test"
    )

    import_sample(client, sample_data)

    with capture_dashboard_context() as rendered:
        response = client.get("/dashboard")

    assert response.status_code == 200

    assert rendered[-1]["summary"]["target_name"] == (
        "Dashboard-Replacement-Test"
    )


def test_session_isolation(client, sample_data):

    import_sample(client, sample_data)

    another_client = app.test_client()

    response = another_client.get("/dashboard")

    assert response.status_code == 200

    assert (
        "No Active Assessment"
        in response.get_data(as_text=True)
    )