import json
from pathlib import Path
from jsonschema import Draft202012Validator, FormatChecker


SCHEMA_PATH = (
    Path(__file__).resolve().parents[1]
    / "schemas"
    / "finding_schema.json"
)


def validate_findings(data):

    with SCHEMA_PATH.open("r", encoding="utf-8-sig") as file:
        schema = json.load(file)

    validator = Draft202012Validator(
        schema,
        format_checker=FormatChecker()
    )

    validator.validate(data)

    return True