"""JSON Schema for `agent-latch --format json` (report_schema `agentlatch.report/1`).

The schema is the contract for anything that reads the report: a dashboard, a CI step or another
tool. It is checked against real reports in the tests, so a change to the report that is not
reflected here fails a test. Keeping it in code (not only as a file) means it ships in the wheel
without package-data configuration and cannot drift from the generated copy in
`docs/report-schema.json`.

`python -I -m agent_latch.schema > docs/report-schema.json` regenerates the file.

The schema checks shape, not truth: a report that passes still needs a human to read its findings.
"""

from __future__ import annotations

import json
from typing import Any

SCHEMA_ID = "https://github.com/AgentLatch/agent-latch/blob/main/docs/report-schema.json"

_SEVERITIES = ["critical", "high", "medium", "low", "info", "unknown"]
_CONFIDENCES = ["high", "medium", "low"]
_VERDICTS = ["strong", "probable", "needs_review"]
_SKIP_REASONS = ["symlink", "too_large", "binary", "unreadable"]


def _path_list() -> dict[str, Any]:
    return {
        "type": "object",
        "required": ["count", "paths"],
        "additionalProperties": False,
        "properties": {
            "count": {"type": "integer", "minimum": 0},
            "paths": {"type": "array", "items": {"type": "string"}},
        },
    }


REPORT_SCHEMA: dict[str, Any] = {
    "$schema": "https://json-schema.org/draft/2020-12/schema",
    "$id": SCHEMA_ID,
    "title": "AgentLatch scan report",
    "type": "object",
    "required": [
        "report_schema",
        "scanner",
        "scan_target",
        "finding_count",
        "suppressed_count",
        "hidden_below_min_severity",
        "scan_coverage",
        "findings",
        "owasp_agentic",
        "disclaimer",
    ],
    "properties": {
        "report_schema": {"const": "agentlatch.report/1"},
        "scanner": {
            "type": "object",
            "required": ["name", "version"],
            "properties": {"name": {"const": "AgentLatch"}, "version": {"type": "string"}},
        },
        "scan_target": {"type": "string"},
        "manifest": {"type": ["string", "null"]},
        "finding_count": {"type": "integer", "minimum": 0},
        "suppressed_count": {"type": "integer", "minimum": 0},
        "min_severity": {"type": ["string", "null"]},
        "hidden_below_min_severity": {"type": "integer", "minimum": 0},
        "dependency_audit": {
            "type": ["object", "null"],
            "required": ["status", "manifest_count", "note"],
            "properties": {
                "status": {"enum": ["completed", "no_supported_manifests"]},
                "manifest_count": {"type": "integer", "minimum": 0},
                "note": {"type": "string"},
            },
        },
        "scan_coverage": {
            "type": ["object", "null"],
            "required": [
                "files_seen",
                "files_read",
                "python_files",
                "python_unparsed",
                "yaml_files",
                "yaml_unparsed",
                "prompt_files",
                "unreadable_directories",
                "skipped",
                "skipped_paths",
                "installed_environments_skipped",
                "size_limit_bytes",
                "complete",
                "note",
            ],
            "additionalProperties": False,
            "properties": {
                "files_seen": {"type": "integer", "minimum": 0},
                "files_read": {"type": "integer", "minimum": 0},
                "python_files": {"type": "integer", "minimum": 0},
                "python_unparsed": _path_list(),
                "yaml_files": {"type": "integer", "minimum": 0},
                "yaml_unparsed": _path_list(),
                "prompt_files": {"type": "integer", "minimum": 0},
                "unreadable_directories": _path_list(),
                "skipped": {
                    "type": "object",
                    "required": _SKIP_REASONS,
                    "additionalProperties": False,
                    "properties": {
                        reason: {"type": "integer", "minimum": 0} for reason in _SKIP_REASONS
                    },
                },
                "skipped_paths": {
                    "type": "array",
                    "items": {
                        "type": "object",
                        "required": ["reason", "path"],
                        "additionalProperties": False,
                        "properties": {
                            "reason": {"enum": _SKIP_REASONS},
                            "path": {"type": "string"},
                        },
                    },
                },
                "installed_environments_skipped": _path_list(),
                "size_limit_bytes": {"type": "integer", "minimum": 0},
                "complete": {"type": "boolean"},
                "note": {"type": "string"},
            },
        },
        "findings": {"type": "array", "items": {"$ref": "#/$defs/finding"}},
        "owasp_agentic": {
            "type": "object",
            "required": ["title", "url", "categories", "note"],
            "properties": {
                "title": {"type": "string"},
                "url": {"type": "string"},
                "categories": {
                    "type": "array",
                    "minItems": 10,
                    "maxItems": 10,
                    "items": {"$ref": "#/$defs/category_coverage"},
                },
                "note": {"type": "string"},
            },
        },
        "disclaimer": {"type": "string"},
    },
    "$defs": {
        "finding": {
            "type": "object",
            "required": [
                "rule_id",
                "short_id",
                "gate",
                "title",
                "severity",
                "confidence",
                "verdict",
                "message",
                "path",
                "line",
                "column",
                "owasp",
                "owasp_categories",
                "evidence",
            ],
            "additionalProperties": False,
            "properties": {
                "rule_id": {"type": "string", "minLength": 1},
                "short_id": {"type": "string", "minLength": 1},
                "gate": {
                    "type": ["object", "null"],
                    "required": ["id", "name"],
                    "properties": {
                        "id": {"type": "string", "pattern": "^ALR[0-9]{2}$"},
                        "name": {"type": "string"},
                    },
                },
                "title": {"type": "string"},
                "severity": {"enum": _SEVERITIES},
                "confidence": {"enum": _CONFIDENCES},
                "verdict": {"enum": _VERDICTS},
                "message": {"type": "string"},
                "path": {"type": "string"},
                "line": {"type": "integer", "minimum": 0},
                "column": {"type": "integer", "minimum": 0},
                "owasp": {"type": "array", "items": {"type": "string", "pattern": "^ASI(0[1-9]|10)$"}},
                "owasp_categories": {
                    "type": "array",
                    "items": {
                        "type": "object",
                        "required": ["id", "name"],
                        "properties": {"id": {"type": "string"}, "name": {"type": "string"}},
                    },
                },
                "evidence": {"type": "string"},
            },
        },
        "category_coverage": {
            "type": "object",
            "required": ["id", "name", "finding_count", "has_checks", "rules"],
            "properties": {
                "id": {"type": "string", "pattern": "^ASI(0[1-9]|10)$"},
                "name": {"type": "string"},
                "finding_count": {"type": "integer", "minimum": 0},
                "has_checks": {"type": "boolean"},
                "rules": {"type": "array", "items": {"type": "string"}},
            },
        },
    },
}


def render_json() -> str:
    return json.dumps(REPORT_SCHEMA, indent=2, ensure_ascii=False) + "\n"


if __name__ == "__main__":
    print(render_json(), end="")
